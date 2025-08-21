using Microsoft.Data.SqlClient;
using Microsoft.IdentityModel.Tokens;
using System.Data;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

public static class UserEndpoints
{
    public static void MapUserEndpoints(this WebApplication app)
    {
        var jwtKey = app.Configuration["Jwt:Key"] ?? "supersecretkey123!";
        var jwtIssuer = app.Configuration["Jwt:Issuer"] ?? "MinimalApiDemo";
        var jwtAudience = app.Configuration["Jwt:Audience"] ?? "MinimalApiDemoClient";
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));

        // ===== Helpers =====
        string HashPassword(string password)
        {
            var salt = new byte[16];
            using var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
            rng.GetBytes(salt);

            var hashed = Convert.ToBase64String(Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2(
                password: password,
                salt: salt,
                prf: Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf.HMACSHA256,
                iterationCount: 10000,
                numBytesRequested: 32));

            return $"{Convert.ToBase64String(salt)}:{hashed}";
        }

        bool VerifyPassword(string password, string storedHash)
        {
            if (string.IsNullOrEmpty(storedHash)) return false;

            var parts = storedHash.Split(':');
            if (parts.Length != 2) return false;

            var salt = Convert.FromBase64String(parts[0]);
            var stored = parts[1];

            var hashed = Convert.ToBase64String(Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2(
                password: password,
                salt: salt,
                prf: Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf.HMACSHA256,
                iterationCount: 10000,
                numBytesRequested: 32));

            return hashed == stored;
        }

        string GenerateJwt(string userId, out DateTime expiry)
        {
            var tokenHandler = new JwtSecurityTokenHandler();
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, userId)
            };
            expiry = DateTime.UtcNow.AddMinutes(15);
            var token = new JwtSecurityToken(
                issuer: jwtIssuer,
                audience: jwtAudience,
                claims: claims,
                expires: expiry,
                signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256)
            );
            return tokenHandler.WriteToken(token);
        }

        static string GenerateRefreshToken()
        {
            var randomBytes = new byte[64]; // 512 bits (~similar length to JWT)
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomBytes);
            return Convert.ToBase64String(randomBytes);
        }

        // ===== Endpoints =====

        // Register
        app.MapPost("/register", async (RegisterRequest req, SqlConnection conn) =>
        {
            using var cmd = new SqlCommand("sp_RegisterUser", conn)
            {
                CommandType = CommandType.StoredProcedure
            };
            cmd.Parameters.AddWithValue("@Username", req.Username);
            cmd.Parameters.AddWithValue("@PasswordHash", HashPassword(req.Password));
            cmd.Parameters.AddWithValue("@FullName", req.FullName);
            cmd.Parameters.AddWithValue("@Email", req.Email);

            await conn.OpenAsync();
            try
            {
                await cmd.ExecuteNonQueryAsync();
                return Results.Ok(new { Message = "User registered successfully" });
            }
            catch (SqlException ex)
            {
                return Results.BadRequest(new { Error = ex.Message });
            }
        });

        // Login
        app.MapPost("/login", async (LoginRequest req, SqlConnection conn) =>
        {
            using var cmd = new SqlCommand("sp_LoginUser", conn)
            {
                CommandType = CommandType.StoredProcedure
            };
            cmd.Parameters.AddWithValue("@Username", req.Username);

            await conn.OpenAsync();
            using var reader = await cmd.ExecuteReaderAsync();
            if (!reader.Read()) return Results.Unauthorized();

            var userId = reader["Id"]?.ToString();
            var passwordHash = reader["PasswordHash"]?.ToString();

            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(passwordHash) || !VerifyPassword(req.Password, passwordHash))
                return Results.Unauthorized();

            var accessToken = GenerateJwt(userId!, out var accessExpiry);
            var refreshToken = GenerateRefreshToken();
            var refreshExpiry = DateTime.UtcNow.AddDays(7); // example: 7 days

            reader.Close();

            // Save token
            using var saveCmd = new SqlCommand("sp_SaveUserToken", conn)
            {
                CommandType = CommandType.StoredProcedure
            };
            saveCmd.Parameters.AddWithValue("@UserId", Guid.Parse(userId));
            saveCmd.Parameters.AddWithValue("@AccessToken", accessToken);
            saveCmd.Parameters.AddWithValue("@RefreshToken", refreshToken);
            saveCmd.Parameters.AddWithValue("@AccessTokenExpiry", accessExpiry);
            saveCmd.Parameters.AddWithValue("@RefreshTokenExpiry", refreshExpiry);
            await saveCmd.ExecuteNonQueryAsync();

            return Results.Ok(new
            {
                AccessToken = accessToken,
                AccessTokenExpiry = accessExpiry,
                RefreshToken = refreshToken,
                RefreshTokenExpiry = refreshExpiry
            });
        });

        // Get Profile
        app.MapGet("/profile", async (HttpContext ctx, SqlConnection conn) =>
        {
            var userId = ctx.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) return Results.Unauthorized();

            using var cmd = new SqlCommand("sp_GetProfile", conn)
            {
                CommandType = CommandType.StoredProcedure
            };
            cmd.Parameters.AddWithValue("@UserId", Guid.Parse(userId));

            await conn.OpenAsync();
            using var reader = await cmd.ExecuteReaderAsync();
            if (!reader.Read()) return Results.NotFound();

            return Results.Ok(new UserProfile(
                reader["Username"]?.ToString() ?? string.Empty,
                reader["FullName"]?.ToString() ?? string.Empty,
                reader["Email"]?.ToString() ?? string.Empty,
                reader["CreatedDate"] as DateTime? ?? DateTime.MinValue,
                reader["UpdatedDate"] as DateTime?,
                (bool)(reader["IsActive"] ?? false)
            ));
        }).RequireAuthorization();

        // Update Profile
        app.MapPut("/profile", async (UpdateProfileRequest req, HttpContext ctx, SqlConnection conn) =>
        {
            var userId = ctx.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) return Results.Unauthorized();

            using var cmd = new SqlCommand("sp_UpdateProfile", conn)
            {
                CommandType = CommandType.StoredProcedure
            };
            cmd.Parameters.AddWithValue("@UserId", Guid.Parse(userId));
            cmd.Parameters.AddWithValue("@FullName", req.FullName);
            cmd.Parameters.AddWithValue("@Email", req.Email);

            await conn.OpenAsync();
            var rows = await cmd.ExecuteNonQueryAsync();
            return rows > 0
                ? Results.Ok(new { Message = "Profile updated successfully", UpdatedDate = DateTime.Now })
                : Results.NotFound(new { Message = "User not found or inactive" });
        }).RequireAuthorization();
    }
}
