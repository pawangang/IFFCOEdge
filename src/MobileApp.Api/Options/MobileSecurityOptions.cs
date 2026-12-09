namespace MobileApp.Api.Options;

/// <summary>
/// Security policies tailored for mobile app clients.
/// </summary>
public sealed class MobileSecurityOptions
{
    public const string SectionName = "MobileSecurity";

    /// <summary>
    /// When enabled, requests to /api/* must include a valid X-Api-Key header matching ClientApiKey.
    /// Note: Mobile app keys are NOT strong secrets alone; always pair with user JWTs and TLS/certificate pinning.
    /// </summary>
    public bool RequireClientApiKey { get; init; } = false;

    /// <summary>
    /// Expected value of X-Api-Key when RequireClientApiKey is true.
    /// </summary>
    public string? ClientApiKey { get; init; }

    /// <summary>
    /// Allowed CORS origins (only needed if a web dashboard or Expo Web calls this API).
    /// Native iOS/Android clients do not require CORS.
    /// </summary>
    public string[] AllowedCorsOrigins { get; init; } = [];
}

