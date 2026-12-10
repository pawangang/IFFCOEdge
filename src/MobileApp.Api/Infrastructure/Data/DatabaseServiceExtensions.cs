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
                    oracleConn = configuration["ConnectionString:DataConnection"];
                }

                if (string.IsNullOrWhiteSpace(oracleConn))
                {
                    throw new InvalidOperationException(
                        "Database:Provider is set to 'Oracle', but neither ConnectionStrings:Oracle nor ConnectionString:DataConnection is configured.");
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

                var schemaName = ResolveOracleSchema(dbOptions, configuration);

                options.UseOracle(oracleConn, oracle =>
                {
                    oracle.CommandTimeout(30);
                    if (!string.IsNullOrWhiteSpace(schemaName))
                    {
                        oracle.MigrationsHistoryTable("__EFMigrationsHistory", schemaName);
                    }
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

    internal static string? ResolveOracleSchema(DatabaseOptions dbOptions, IConfiguration configuration)
    {
        var schema = !string.IsNullOrWhiteSpace(dbOptions.OracleSchema)
            ? dbOptions.OracleSchema
            : configuration["ConnectionString:SchemaName"];

        return string.IsNullOrWhiteSpace(schema) ? null : schema.Trim();
    }
}
