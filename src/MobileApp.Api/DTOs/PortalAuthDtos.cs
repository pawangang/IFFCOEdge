using System.ComponentModel.DataAnnotations;

namespace MobileApp.Api.DTOs;

public sealed record PortalLoginRequest(
    [Required, MinLength(1), MaxLength(64)] string UserId,
    [Required, MinLength(1), MaxLength(128)] string Password,
    [Required, MinLength(4), MaxLength(128)] string DeviceId,
    [Required, MinLength(2), MaxLength(150)] string DeviceName);

public sealed record PortalUserDetailsDto(
    int Valid,
    string UserId,
    string? MobileNo,
    string PartyName,
    string? State,
    string? Fo,
    string FromPeriod,
    string UptoPeriod,
    string? OfficeZone,
    string? Email);

public sealed record PortalLoginResponse(
    string AccessToken,
    string RefreshToken,
    string TokenType,
    int ExpiresInSeconds,
    PortalUserDetailsDto Details);
