using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace MobileApp.Api.Tests;

public sealed class ApiWebApplicationFactory : WebApplicationFactory<Program>, IDisposable
{
    private readonly string _dbPath = Path.Combine(
        Path.GetTempPath(),
        $"mobileapp_test_{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Database:Provider"] = "Sqlite",
                ["Database:AutoMigrateOnStartup"] = "true",
                ["ConnectionStrings:Sqlite"] = $"Data Source={_dbPath}",
                ["Jwt:Issuer"] = "MobileApp.Api.Tests",
                ["Jwt:Audience"] = "MobileApp.Clients.Tests",
                ["Jwt:SigningKey"] = "TestOnlySigningKey_MustBeAtLeast32CharactersLong_123456!",
                ["Jwt:AccessTokenMinutes"] = "15",
                ["Jwt:RefreshTokenDays"] = "7",
                ["MobileSecurity:RequireClientApiKey"] = "false"
            });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && File.Exists(_dbPath))
        {
            try
            {
                File.Delete(_dbPath);
            }
            catch
            {
                // Best-effort cleanup of temp SQLite file
            }
        }
    }
}

