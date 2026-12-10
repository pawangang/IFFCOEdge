using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.DTOs;
using MobileApp.Api.Infrastructure.Data;
using MobileApp.Api.Options;

namespace MobileApp.Api.Infrastructure.Security;

/// <summary>
/// Issues short-lived JWT access tokens and opaque, SHA-256 hashed rotating refresh tokens
/// with device binding and token reuse detection.
/// </summary>
public sealed class TokenService : ITokenService
{
    public const string PortalUserPrefix = "pno_";

    private readonly AppDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly JwtOptions _jwtOptions;
    private readonly ILogger<TokenService> _logger;

    public TokenService(
        AppDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        IOptions<JwtOptions> jwtOptions,
        ILogger<TokenService> logger)
    {
        _dbContext = dbContext;
        _userManager = userManager;
        _jwtOptions = jwtOptions.Value;
        _logger = logger;
    }

    public async Task<AuthTokenResponse> IssueTokensAsync(
        ApplicationUser user,
        IReadOnlyCollection<string> roles,
        string deviceId,
        string deviceName,
        string? ipAddress,
        CancellationToken cancellationToken = default,
        IReadOnlyDictionary<string, string>? extraClaims = null)
    {
        var familyId = Guid.NewGuid().ToString("N");
        var rawRefreshToken = GenerateSecureToken();
        var refreshHash = HashToken(rawRefreshToken);

        // Revoke any prior active refresh token for this exact user + device to keep one active session per device
        var priorDeviceTokens = await _dbContext.RefreshTokens
            .Where(t => t.UserId == user.Id && t.DeviceId == deviceId && t.RevokedAtUtc == null)
            .ToListAsync(cancellationToken);

        foreach (var oldToken in priorDeviceTokens)
        {
            oldToken.RevokedAtUtc = DateTime.UtcNow;
            oldToken.RevocationReason = "Superseded by new login on same device";
        }

        var refreshEntity = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = refreshHash,
            TokenFamilyId = familyId,
            DeviceId = deviceId,
            DeviceName = deviceName,
            CreatedByIp = ipAddress,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_jwtOptions.RefreshTokenDays)
        };

        _dbContext.RefreshTokens.Add(refreshEntity);
        await _dbContext.SaveChangesAsync(cancellationToken);

        var accessToken = CreateJwtAccessToken(user, roles, deviceId, extraClaims);
        return new AuthTokenResponse(
            AccessToken: accessToken,
            RefreshToken: rawRefreshToken,
            TokenType: "Bearer",
            ExpiresInSeconds: _jwtOptions.AccessTokenMinutes * 60,
            User: new UserSummaryDto(user.Id, user.Email ?? string.Empty, user.FullName, roles));
    }

    public async Task<(AuthTokenResponse? Response, string? Error)> RefreshAsync(
        string rawRefreshToken,
        string deviceId,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        var tokenHash = HashToken(rawRefreshToken);

        var existingToken = await _dbContext.RefreshTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (existingToken is null)
        {
            return (null, "Invalid refresh token.");
        }

        // Reuse detection: if a previously rotated/revoked token is replayed, revoke entire family
        if (existingToken.IsRevoked)
        {
            _logger.LogWarning(
                "Refresh token reuse detected for User {UserId}, Family {FamilyId}, Device {DeviceId}. Revoking token family.",
                existingToken.UserId,
                existingToken.TokenFamilyId,
                deviceId);

            await RevokeFamilyTokensAsync(
                existingToken.UserId,
                existingToken.TokenFamilyId,
                "Security alert: refresh token reuse detected",
                cancellationToken);

            return (null, "Refresh token has been revoked. Please sign in again.");
        }

        if (existingToken.IsExpired)
        {
            existingToken.RevokedAtUtc = DateTime.UtcNow;
            existingToken.RevocationReason = "Expired";
            await _dbContext.SaveChangesAsync(cancellationToken);
            return (null, "Refresh token has expired. Please sign in again.");
        }

        if (!string.Equals(existingToken.DeviceId, deviceId, StringComparison.Ordinal))
        {
            _logger.LogWarning(
                "Refresh token device mismatch for User {UserId}. Expected {ExpectedDevice}, received {ActualDevice}.",
                existingToken.UserId,
                existingToken.DeviceId,
                deviceId);

            existingToken.RevokedAtUtc = DateTime.UtcNow;
            existingToken.RevocationReason = "Device mismatch";
            await _dbContext.SaveChangesAsync(cancellationToken);
            return (null, "Invalid device binding for refresh token.");
        }

        if (!existingToken.User.IsActive)
        {
            return (null, "Account is disabled.");
        }

        // Rotate token in the same token family
        var newRawRefreshToken = GenerateSecureToken();
        var newRefreshHash = HashToken(newRawRefreshToken);

        existingToken.RevokedAtUtc = DateTime.UtcNow;
        existingToken.RevocationReason = "Rotated";
        existingToken.ReplacedByTokenHash = newRefreshHash;

        var replacementToken = new RefreshToken
        {
            UserId = existingToken.UserId,
            TokenHash = newRefreshHash,
            TokenFamilyId = existingToken.TokenFamilyId,
            DeviceId = existingToken.DeviceId,
            DeviceName = existingToken.DeviceName,
            CreatedByIp = ipAddress,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_jwtOptions.RefreshTokenDays)
        };

        _dbContext.RefreshTokens.Add(replacementToken);
        await _dbContext.SaveChangesAsync(cancellationToken);

        var roles = (await _userManager.GetRolesAsync(existingToken.User)).ToArray();
        var accessToken = CreateJwtAccessToken(existingToken.User, roles, existingToken.DeviceId);

        var response = new AuthTokenResponse(
            AccessToken: accessToken,
            RefreshToken: newRawRefreshToken,
            TokenType: "Bearer",
            ExpiresInSeconds: _jwtOptions.AccessTokenMinutes * 60,
            User: new UserSummaryDto(
                existingToken.User.Id,
                existingToken.User.Email ?? string.Empty,
                existingToken.User.FullName,
                roles));

        return (response, null);
    }

    public async Task<bool> RevokeTokenAsync(
        string rawRefreshToken,
        string reason,
        CancellationToken cancellationToken = default)
    {
        var tokenHash = HashToken(rawRefreshToken);
        var token = await _dbContext.RefreshTokens
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (token is null || token.IsRevoked)
        {
            return false;
        }

        token.RevokedAtUtc = DateTime.UtcNow;
        token.RevocationReason = reason;
        await _dbContext.SaveChangesAsync(cancellationToken);
        return true;
    }

    public async Task<int> RevokeAllUserTokensAsync(
        Guid userId,
        string reason,
        CancellationToken cancellationToken = default)
    {
        var activeTokens = await _dbContext.RefreshTokens
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null)
            .ToListAsync(cancellationToken);

        if (activeTokens.Count == 0)
        {
            return 0;
        }

        var now = DateTime.UtcNow;
        foreach (var token in activeTokens)
        {
            token.RevokedAtUtc = now;
            token.RevocationReason = reason;
        }

        await _dbContext.SaveChangesAsync(cancellationToken);
        return activeTokens.Count;
    }

    private async Task RevokeFamilyTokensAsync(
        Guid userId,
        string familyId,
        string reason,
        CancellationToken cancellationToken)
    {
        var familyTokens = await _dbContext.RefreshTokens
            .Where(t => t.UserId == userId && t.TokenFamilyId == familyId && t.RevokedAtUtc == null)
            .ToListAsync(cancellationToken);

        var now = DateTime.UtcNow;
        foreach (var token in familyTokens)
        {
            token.RevokedAtUtc = now;
            token.RevocationReason = reason;
        }

        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    private string CreateJwtAccessToken(
        ApplicationUser user,
        IReadOnlyCollection<string> roles,
        string deviceId,
        IReadOnlyDictionary<string, string>? extraClaims = null)
    {
        var keyBytes = Encoding.UTF8.GetBytes(_jwtOptions.SigningKey);
        var signingKey = new SymmetricSecurityKey(keyBytes);
        var credentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Email, user.Email ?? string.Empty),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new("device_id", deviceId),
            new("full_name", user.FullName)
        };

        if (user.UserName is not null &&
            user.UserName.StartsWith(PortalUserPrefix, StringComparison.OrdinalIgnoreCase))
        {
            claims.Add(new Claim("portal_user_id", user.UserName[PortalUserPrefix.Length..]));
        }

        if (extraClaims is not null)
        {
            foreach (var (claimType, claimValue) in extraClaims)
            {
                if (!claims.Any(c => string.Equals(c.Type, claimType, StringComparison.Ordinal)))
                {
                    claims.Add(new Claim(claimType, claimValue));
                }
            }
        }

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var now = DateTime.UtcNow;
        var token = new JwtSecurityToken(
            issuer: _jwtOptions.Issuer,
            audience: _jwtOptions.Audience,
            claims: claims,
            notBefore: now,
            expires: now.AddMinutes(_jwtOptions.AccessTokenMinutes),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static string GenerateSecureToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return Base64UrlEncoder.Encode(bytes);
    }

    private static string HashToken(string rawToken)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexString(hash);
    }
}

