using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.DTOs;
using MobileApp.Api.Infrastructure.Security;

namespace MobileApp.Api.Controllers;

/// <summary>
/// Authenticates mobile users via Oracle IFFCOPARTY.LOGIN.VALIDATEPASSWDMOB
/// and returns employee/FO details along with JWT + rotating refresh tokens.
/// </summary>
[ApiController]
[Route("api/v1/portal-auth")]
public sealed class PortalAuthController : ControllerBase
{
    private readonly IOraclePortalAuthService _portalAuthService;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ITokenService _tokenService;
    private readonly ILogger<PortalAuthController> _logger;

    public PortalAuthController(
        IOraclePortalAuthService portalAuthService,
        UserManager<ApplicationUser> userManager,
        ITokenService tokenService,
        ILogger<PortalAuthController> logger)
    {
        _portalAuthService = portalAuthService;
        _userManager = userManager;
        _tokenService = tokenService;
        _logger = logger;
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    [ProducesResponseType(typeof(PortalLoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status429TooManyRequests)]
    public async Task<ActionResult<PortalLoginResponse>> Login(
        [FromBody] PortalLoginRequest request,
        CancellationToken cancellationToken)
    {
        var trimmedUserId = request.UserId.Trim();
        var details = await _portalAuthService.AuthenticateAsync(
            trimmedUserId,
            request.Password,
            cancellationToken);

        if (details is null || details.Valid != 1)
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Authentication failed",
                Detail = "Invalid user ID or password."
            });
        }

        var user = await UpsertPortalShadowUserAsync(details);
        if (user is null || !user.IsActive)
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Authentication failed",
                Detail = "Account is disabled."
            });
        }

        var roles = (await _userManager.GetRolesAsync(user)).ToArray();
        var extraClaims = BuildPortalClaims(details);

        var tokens = await _tokenService.IssueTokensAsync(
            user,
            roles,
            request.DeviceId.Trim(),
            request.DeviceName.Trim(),
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            cancellationToken,
            extraClaims);

        return Ok(new PortalLoginResponse(
            AccessToken: tokens.AccessToken,
            RefreshToken: tokens.RefreshToken,
            TokenType: tokens.TokenType,
            ExpiresInSeconds: tokens.ExpiresInSeconds,
            Details: details));
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    [ProducesResponseType(typeof(PortalLoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<PortalLoginResponse>> Refresh(
        [FromBody] RefreshTokenRequest request,
        CancellationToken cancellationToken)
    {
        var (tokens, error) = await _tokenService.RefreshAsync(
            request.RefreshToken,
            request.DeviceId.Trim(),
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            cancellationToken);

        if (tokens is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Token refresh failed",
                Detail = error ?? "Invalid refresh token."
            });
        }

        var user = await _userManager.FindByIdAsync(tokens.User.Id.ToString());
        var portalUserId = user?.UserName is not null &&
                           user.UserName.StartsWith(TokenService.PortalUserPrefix, StringComparison.OrdinalIgnoreCase)
            ? user.UserName[TokenService.PortalUserPrefix.Length..]
            : null;

        if (string.IsNullOrWhiteSpace(portalUserId))
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Token refresh failed",
                Detail = "Token does not belong to a portal user."
            });
        }

        var details = await _portalAuthService.GetUserDetailsAsync(portalUserId, cancellationToken);
        if (details is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "User details unavailable",
                Detail = "Unable to load portal user details."
            });
        }

        return Ok(new PortalLoginResponse(
            AccessToken: tokens.AccessToken,
            RefreshToken: tokens.RefreshToken,
            TokenType: tokens.TokenType,
            ExpiresInSeconds: tokens.ExpiresInSeconds,
            Details: details));
    }

    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType(typeof(PortalUserDetailsDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<PortalUserDetailsDto>> GetMyDetails(
        CancellationToken cancellationToken)
    {
        var portalUserId = User.GetPortalUserId();
        if (string.IsNullOrWhiteSpace(portalUserId))
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Invalid token",
                Detail = "Authenticated token does not include a portal user identifier."
            });
        }

        var details = await _portalAuthService.GetUserDetailsAsync(portalUserId, cancellationToken);
        return details is null ? NotFound() : Ok(details);
    }

    private async Task<ApplicationUser?> UpsertPortalShadowUserAsync(PortalUserDetailsDto details)
    {
        var shadowUserName = $"{TokenService.PortalUserPrefix}{details.UserId.Trim()}";
        var existing = await _userManager.FindByNameAsync(shadowUserName);
        if (existing is not null)
        {
            existing.FullName = details.PartyName;
            existing.LastLoginAtUtc = DateTime.UtcNow;
            await _userManager.UpdateAsync(existing);
            return existing;
        }

        var candidateEmail = !string.IsNullOrWhiteSpace(details.Email)
            ? details.Email.Trim().ToLowerInvariant()
            : $"{details.UserId.Trim().ToLowerInvariant()}@portal.local";

        if (await _userManager.FindByEmailAsync(candidateEmail) is not null)
        {
            candidateEmail = $"{details.UserId.Trim().ToLowerInvariant()}@portal.local";
        }

        var created = new ApplicationUser
        {
            UserName = shadowUserName,
            Email = candidateEmail,
            FullName = details.PartyName,
            IsActive = true,
            CreatedAtUtc = DateTime.UtcNow,
            LastLoginAtUtc = DateTime.UtcNow
        };

        var createResult = await _userManager.CreateAsync(created);
        if (!createResult.Succeeded)
        {
            _logger.LogError(
                "Failed to create shadow portal user for {UserId}: {Errors}",
                details.UserId,
                string.Join("; ", createResult.Errors.Select(e => $"{e.Code}:{e.Description}")));
            return null;
        }

        await _userManager.AddToRoleAsync(created, "User");
        return created;
    }

    private static Dictionary<string, string> BuildPortalClaims(PortalUserDetailsDto details)
    {
        var claims = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["portal_user_id"] = details.UserId
        };

        if (!string.IsNullOrWhiteSpace(details.State))
        {
            claims["state"] = details.State;
        }

        if (!string.IsNullOrWhiteSpace(details.Fo))
        {
            claims["fo"] = details.Fo;
        }

        if (!string.IsNullOrWhiteSpace(details.OfficeZone))
        {
            claims["office_zone"] = details.OfficeZone;
        }

        return claims;
    }
}
