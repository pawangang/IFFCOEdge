using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.Options;

namespace MobileApp.Api.Infrastructure.Data;

/// <summary>
/// Ensures schema initialization and seeds default roles (User, Admin).
/// </summary>
public static class DbInitializer
{
    public static readonly string[] DefaultRoles = ["User", "Admin"];

    public static async Task InitializeAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var provider = scope.ServiceProvider;

        var dbOptions = provider.GetRequiredService<IOptions<DatabaseOptions>>().Value;
        var dbContext = provider.GetRequiredService<AppDbContext>();
        var roleManager = provider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();

        if (dbOptions.AutoMigrateOnStartup)
        {
            var pendingMigrations = await dbContext.Database.GetPendingMigrationsAsync();
            if (pendingMigrations.Any())
            {
                await dbContext.Database.MigrateAsync();
            }
            else
            {
                await dbContext.Database.EnsureCreatedAsync();
            }
        }

        foreach (var roleName in DefaultRoles)
        {
            if (!await roleManager.RoleExistsAsync(roleName))
            {
                await roleManager.CreateAsync(new IdentityRole<Guid>(roleName));
            }
        }
    }
}

