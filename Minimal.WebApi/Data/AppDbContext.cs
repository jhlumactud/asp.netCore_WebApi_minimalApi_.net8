using Microsoft.EntityFrameworkCore;
using Minimal.WebApi.Models;

namespace Minimal.WebApi.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions <AppDbContext> options) : base(options)
    {
    }

    public DbSet<User> Users { get; set; }
}
