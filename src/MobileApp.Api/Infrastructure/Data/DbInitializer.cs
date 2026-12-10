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
        var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger("DbInitializer");

        try
        {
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
        catch (Exception ex)
        {
            logger.LogError(
                ex,
                "Database initialization failed for provider '{Provider}'. If using Oracle over a private OCI VCN, verify VPN connectivity or keep Database:Provider set to 'Sqlite' while using ConnectionString:DataConnection for Oracle portal login.",
                dbOptions.Provider);
            throw;
        }
    }
}

