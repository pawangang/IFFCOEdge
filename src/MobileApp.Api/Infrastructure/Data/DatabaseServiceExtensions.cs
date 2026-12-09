using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MobileApp.Api.Options;
using Oracle.ManagedDataAccess.Client;

namespace MobileApp.Api.Infrastructure.Data;

/// <summary>
/// Configures Entity Framework Core for SQLite (local development) or Oracle Cloud Database.
/// </summary>
public static class DatabaseServiceExtensions
{
    public static IServiceCollection AddAppDatabase(
        this IServiceCollection services,
        IConfiguration _)
    {
        services.AddDbContext<AppDbContext>((serviceProvider, options) =>
        {
            var configuration = serviceProvider.GetRequiredService<IConfiguration>();
            var dbOptions = serviceProvider.GetRequiredService<IOptions<DatabaseOptions>>().Value;
            var provider = dbOptions.Provider.Trim();

            if (provider.Equals("Oracle", StringComparison.OrdinalIgnoreCase))
            {
                var oracleConn = configuration.GetConnectionString("Oracle");
                if (string.IsNullOrWhiteSpace(oracleConn))
                {
                    throw new InvalidOperationException(
                        "Database:Provider is set to 'Oracle', but ConnectionStrings:Oracle is missing.");
                }

                if (!string.IsNullOrWhiteSpace(dbOptions.OracleTnsAdmin))
                {
                    OracleConfiguration.TnsAdmin = dbOptions.OracleTnsAdmin;
                }

                if (!string.IsNullOrWhiteSpace(dbOptions.OracleWalletPath))
                {
                    OracleConfiguration.WalletLocation = dbOptions.OracleWalletPath;
                    if (string.IsNullOrWhiteSpace(OracleConfiguration.TnsAdmin))
                    {
                        OracleConfiguration.TnsAdmin = dbOptions.OracleWalletPath;
                    }
                }

                options.UseOracle(oracleConn, oracle =>
                {
                    oracle.CommandTimeout(30);
                });
            }
            else if (provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
            {
                var sqliteConn = configuration.GetConnectionString("Sqlite") ?? "Data Source=mobileapp.db";
                options.UseSqlite(sqliteConn);
            }
            else
            {
                throw new InvalidOperationException(
                    $"Unsupported Database:Provider '{dbOptions.Provider}'. Supported values are 'Sqlite' and 'Oracle'.");
            }
        });

        return services;
    }
}
