namespace MobileApp.Api.Options;

/// <summary>
/// Configuration for switching between local SQLite development and Oracle Cloud Database.
/// </summary>
public sealed class DatabaseOptions
{
    public const string SectionName = "Database";

    /// <summary>
    /// Supported values: "Sqlite" or "Oracle".
    /// </summary>
    public string Provider { get; init; } = "Sqlite";

    /// <summary>
    /// Optional default Oracle schema name (falls back to ConnectionString:SchemaName).
    /// </summary>
    public string? OracleSchema { get; init; }

    /// <summary>
    /// Optional path to extracted Oracle Autonomous Database Wallet directory.
    /// </summary>
    public string? OracleWalletPath { get; init; }

    /// <summary>
    /// Optional TNS_ADMIN directory path if different from OracleWalletPath.
    /// </summary>
    public string? OracleTnsAdmin { get; init; }

    /// <summary>
    /// Automatically applies pending EF Core migrations or creates schema on startup in Development.
    /// Set to false in Production and run migrations via CI/CD.
    /// </summary>
    public bool AutoMigrateOnStartup { get; init; } = true;
}
