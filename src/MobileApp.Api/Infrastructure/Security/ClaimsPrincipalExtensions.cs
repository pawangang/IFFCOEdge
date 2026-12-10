using System.Security.Claims;

namespace MobileApp.Api.Infrastructure.Security;

public static class ClaimsPrincipalExtensions
{
    public static Guid GetRequiredUserId(this ClaimsPrincipal user)
    {
        var raw = user.FindFirstValue(ClaimTypes.NameIdentifier)
                  ?? user.FindFirstValue("sub");

        if (!Guid.TryParse(raw, out var userId))
        {
            throw new UnauthorizedAccessException("Authenticated user identifier claim is missing or invalid.");
        }

        return userId;
    }

    public static string? GetDeviceId(this ClaimsPrincipal user) =>
        user.FindFirstValue("device_id");

    public static string? GetPortalUserId(this ClaimsPrincipal user) =>
        user.FindFirstValue("portal_user_id");
}

