using MobileApp.Api.DTOs;

namespace MobileApp.Api.Infrastructure.Security;

/// <summary>
/// Authenticates portal/mobile users against Oracle IFFCOPARTY.LOGIN.VALIDATEPASSWDMOB
/// and retrieves employee/FO details.
/// </summary>
public interface IOraclePortalAuthService
{
    Task<PortalUserDetailsDto?> AuthenticateAsync(
        string userId,
        string password,
        CancellationToken cancellationToken = default);

    Task<PortalUserDetailsDto?> GetUserDetailsAsync(
        string userId,
        CancellationToken cancellationToken = default);
}
