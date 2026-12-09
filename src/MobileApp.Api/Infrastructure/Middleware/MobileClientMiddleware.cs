using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using MobileApp.Api.Options;

namespace MobileApp.Api.Infrastructure.Middleware;

/// <summary>
/// Optional constant-time client API key check for /api/* endpoints.
/// Helps reject casual unauthenticated scanners when MobileSecurity:RequireClientApiKey is enabled.
/// </summary>
public sealed class MobileClientMiddleware
{
    private const string ApiKeyHeaderName = "X-Api-Key";
    private readonly RequestDelegate _next;
    private readonly MobileSecurityOptions _options;

    public MobileClientMiddleware(RequestDelegate next, IOptions<MobileSecurityOptions> options)
    {
        _next = next;
        _options = options.Value;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (_options.RequireClientApiKey &&
            context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(_options.ClientApiKey))
            {
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                await context.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status500InternalServerError,
                    Title = "Server misconfiguration",
                    Detail = "Mobile client API key is enabled but not configured."
                });
                return;
            }

            if (!context.Request.Headers.TryGetValue(ApiKeyHeaderName, out var providedKey) ||
                !ConstantTimeEquals(providedKey.ToString(), _options.ClientApiKey))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status401Unauthorized,
                    Title = "Invalid mobile client credentials",
                    Detail = $"Missing or invalid {ApiKeyHeaderName} header."
                });
                return;
            }
        }

        await _next(context);
    }

    private static bool ConstantTimeEquals(string a, string b)
    {
        var aBytes = Encoding.UTF8.GetBytes(a);
        var bBytes = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }
}

