using System.ComponentModel.DataAnnotations;

namespace MobileApp.Api.DTOs;

public sealed record RegisterRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MinLength(8), MaxLength(128)] string Password,
    [Required, MinLength(2), MaxLength(150)] string FullName,
    [Required, MinLength(4), MaxLength(128)] string DeviceId,
    [Required, MinLength(2), MaxLength(150)] string DeviceName);

public sealed record LoginRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MaxLength(128)] string Password,
    [Required, MinLength(4), MaxLength(128)] string DeviceId,
    [Required, MinLength(2), MaxLength(150)] string DeviceName);

public sealed record RefreshTokenRequest(
    [Required, MaxLength(512)] string RefreshToken,
    [Required, MinLength(4), MaxLength(128)] string DeviceId);

public sealed record LogoutRequest(
    [Required, MaxLength(512)] string RefreshToken);

public sealed record AuthTokenResponse(
    string AccessToken,
    string RefreshToken,
    string TokenType,
    int ExpiresInSeconds,
    UserSummaryDto User);

public sealed record UserSummaryDto(
    Guid Id,
    string Email,
    string FullName,
    IReadOnlyCollection<string> Roles);

public sealed record ActiveSessionDto(
    Guid SessionId,
    string DeviceId,
    string DeviceName,
    string? CreatedByIp,
    DateTime CreatedAtUtc,
    DateTime ExpiresAtUtc);

