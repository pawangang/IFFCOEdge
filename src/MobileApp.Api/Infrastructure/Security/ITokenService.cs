using MobileApp.Api.Domain.Entities;
using MobileApp.Api.DTOs;

namespace MobileApp.Api.Infrastructure.Security;

public interface ITokenService
{
    Task<AuthTokenResponse> IssueTokensAsync(
        ApplicationUser user,
        IReadOnlyCollection<string> roles,
        string deviceId,
        string deviceName,
        string? ipAddress,
        CancellationToken cancellationToken = default,
        IReadOnlyDictionary<string, string>? extraClaims = null);

    Task<(AuthTokenResponse? Response, string? Error)> RefreshAsync(
        string rawRefreshToken,
        string deviceId,
        string? ipAddress,
        CancellationToken cancellationToken = default);

    Task<bool> RevokeTokenAsync(
        string rawRefreshToken,
        string reason,
        CancellationToken cancellationToken = default);

    Task<int> RevokeAllUserTokensAsync(
        Guid userId,
        string reason,
        CancellationToken cancellationToken = default);
}

