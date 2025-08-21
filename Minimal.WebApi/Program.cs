using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Data.SqlClient;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo { Title = "Minimal API Demo", Version = "v1" });

    // Enable JWT Auth in Swagger UI
    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "Enter your JWT token in this format: Bearer {your token}"
    });

    options.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            new string[] {}
        }
    });
});

// SQL Server connection string
builder.Services.AddScoped<SqlConnection>(sp =>
{
    var connStr = sp.GetRequiredService<IConfiguration>() 
                    .GetConnectionString("MinimalApiConnString");
    if (string.IsNullOrEmpty(connStr))
        throw new Exception("Connection string 'MinimalApiConnString' is missing in appsettings.json.");
    return new SqlConnection(connStr);
});

// JWT config
var jwtKey = builder.Configuration["Jwt:Key"] ?? throw new Exception("JWT Key missing in config");
var jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "MinimalApiDemo";
var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "MinimalApiDemoClient";
var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = jwtIssuer,
            ValidAudience = jwtAudience,
            IssuerSigningKey = key
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseAuthentication();
app.UseAuthorization();

// ===== Register all User Endpoints =====
UserEndpoints.MapUserEndpoints(app);

app.Run();

// ====================== Record Types ======================
// record is similar to a class, but designed for data containers (like DTOs).
record RegisterRequest(string Username, string Password, string FullName, string Email);
record LoginRequest(string Username, string Password);
record RefreshRequest(string RefreshToken);
record UpdateProfileRequest(string FullName, string Email);
record UserProfile(string Username, string FullName, string Email, DateTime CreatedDate, DateTime? UpdatedDate, bool IsActive);
