using System.ComponentModel.DataAnnotations;

namespace MobileApp.Api.Options;

/// <summary>
/// Configuration for JWT signing and validation.
/// </summary>
public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    [Required]
    public string Issuer { get; init; } = string.Empty;

    [Required]
    public string Audience { get; init; } = string.Empty;

    /// <summary>
    /// Symmetric signing key. Must be at least 32 characters (256 bits) for HMAC-SHA256.
    /// Store in User Secrets, Azure Key Vault, or environment variables in production.
    /// </summary>
    [Required]
    [MinLength(32)]
    public string SigningKey { get; init; } = string.Empty;

    [Range(1, 120)]
    public int AccessTokenMinutes { get; init; } = 15;

    [Range(1, 90)]
    public int RefreshTokenDays { get; init; } = 14;
}

