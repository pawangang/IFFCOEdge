using System.Data;
using System.Globalization;
using Microsoft.Extensions.Options;
using MobileApp.Api.DTOs;
using MobileApp.Api.Options;
using Oracle.ManagedDataAccess.Client;

namespace MobileApp.Api.Infrastructure.Security;

/// <summary>
/// Executes the parameterized Oracle portal authentication and employee/FO lookup queries
/// against the configured Oracle connection string.
/// </summary>
public sealed class OraclePortalAuthService : IOraclePortalAuthService
{
    private const string BaseSelectSql = """
        SELECT
            1 AS VALID,
            L.PNO AS USERID,
            TO_CHAR(X.MOBILE_NO) AS MOBILENO,
            X.EMP_NAME AS PARTYNAME,
            L.STATE_CD AS STATE,
            L.OFFICE_CD AS FO,
            '01-' || TO_CHAR(ADD_MONTHS(SYSDATE, -1), 'MM-YYYY') AS FROMPERIOD,
            TO_CHAR(SYSDATE, 'DD-MM-YYYY') AS UPTOPERIOD,
            H_OFF(L.OFFICE_CD) AS OFFICEZONE,
            X.EMAIL_ID AS EMAIL
        FROM
            HRMSADM.V_EB_EMPLOYEE_COMPLETE_DTLS X
        INNER JOIN
        (
            SELECT
                PNO,
                STATE_CD,
                OFFICE_CD
            FROM PORTAL_LOGIN_AS_FO
            WHERE PNO = :USERID

            UNION ALL

            SELECT
                E.PNO,
                E.STATE_CD,
                E.OFFICE_CD
            FROM EVM_EMP E
            WHERE E.PNO = :USERID
              AND E.OFFICE_ASSIGNED_PRIORITY = 'P'
              AND NOT EXISTS
              (
                  SELECT 1
                  FROM PORTAL_LOGIN_AS_FO F
                  WHERE F.PNO = E.PNO
              )
        ) L
            ON L.PNO = X.PERSONAL_NO
        """;

    private const string AuthenticateSql = BaseSelectSql + """

        WHERE
            IFFCOPARTY.LOGIN.VALIDATEPASSWDMOB(
                :USERID,
                :USERPASS
            ) = 1
        """;

    private readonly IConfiguration _configuration;
    private readonly DatabaseOptions _dbOptions;
    private readonly ILogger<OraclePortalAuthService> _logger;

    public OraclePortalAuthService(
        IConfiguration configuration,
        IOptions<DatabaseOptions> dbOptions,
        ILogger<OraclePortalAuthService> logger)
    {
        _configuration = configuration;
        _dbOptions = dbOptions.Value;
        _logger = logger;
    }

    public Task<PortalUserDetailsDto?> AuthenticateAsync(
        string userId,
        string password,
        CancellationToken cancellationToken = default) =>
        ExecutePortalQueryAsync(AuthenticateSql, userId, password, cancellationToken);

    public Task<PortalUserDetailsDto?> GetUserDetailsAsync(
        string userId,
        CancellationToken cancellationToken = default) =>
        ExecutePortalQueryAsync(BaseSelectSql, userId, password: null, cancellationToken);

    private async Task<PortalUserDetailsDto?> ExecutePortalQueryAsync(
        string sql,
        string userId,
        string? password,
        CancellationToken cancellationToken)
    {
        var connectionString = ResolveOracleConnectionString();

        if (!string.IsNullOrWhiteSpace(_dbOptions.OracleTnsAdmin))
        {
            OracleConfiguration.TnsAdmin = _dbOptions.OracleTnsAdmin;
        }

        if (!string.IsNullOrWhiteSpace(_dbOptions.OracleWalletPath))
        {
            OracleConfiguration.WalletLocation = _dbOptions.OracleWalletPath;
            if (string.IsNullOrWhiteSpace(OracleConfiguration.TnsAdmin))
            {
                OracleConfiguration.TnsAdmin = _dbOptions.OracleWalletPath;
            }
        }

        await using var connection = new OracleConnection(connectionString);
        await connection.OpenAsync(cancellationToken);

        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.Text;
        command.CommandText = sql;
        command.BindByName = true;
        command.CommandTimeout = 30;

        command.Parameters.Add(new OracleParameter("USERID", OracleDbType.Varchar2, userId.Trim(), ParameterDirection.Input));
        if (password is not null)
        {
            command.Parameters.Add(new OracleParameter("USERPASS", OracleDbType.Varchar2, password, ParameterDirection.Input));
        }

        await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SingleRow, cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var valid = reader.IsDBNull(reader.GetOrdinal("VALID"))
            ? 0
            : Convert.ToInt32(reader.GetValue(reader.GetOrdinal("VALID")), CultureInfo.InvariantCulture);

        if (valid != 1)
        {
            _logger.LogWarning("Oracle portal query returned non-valid status {Valid} for user {UserId}.", valid, userId);
            return null;
        }

        return new PortalUserDetailsDto(
            Valid: valid,
            UserId: GetString(reader, "USERID") ?? userId.Trim(),
            MobileNo: GetString(reader, "MOBILENO"),
            PartyName: GetString(reader, "PARTYNAME") ?? string.Empty,
            State: GetString(reader, "STATE"),
            Fo: GetString(reader, "FO"),
            FromPeriod: GetString(reader, "FROMPERIOD") ?? string.Empty,
            UptoPeriod: GetString(reader, "UPTOPERIOD") ?? string.Empty,
            OfficeZone: GetString(reader, "OFFICEZONE"),
            Email: GetString(reader, "EMAIL"));
    }

    private string ResolveOracleConnectionString()
    {
        var conn = _configuration.GetConnectionString("Oracle");
        if (string.IsNullOrWhiteSpace(conn))
        {
            conn = _configuration["ConnectionString:DataConnection"];
        }

        if (string.IsNullOrWhiteSpace(conn))
        {
            throw new InvalidOperationException(
                "Oracle portal connection string is missing. Configure ConnectionString:DataConnection or ConnectionStrings:Oracle via User Secrets or environment variables.");
        }

        return conn;
    }

    private static string? GetString(OracleDataReader reader, string columnName)
    {
        var ordinal = reader.GetOrdinal(columnName);
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }

        return Convert.ToString(reader.GetValue(ordinal), CultureInfo.InvariantCulture)?.Trim();
    }
}
