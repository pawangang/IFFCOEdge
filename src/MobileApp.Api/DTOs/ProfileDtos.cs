using System.ComponentModel.DataAnnotations;

namespace MobileApp.Api.DTOs;

public sealed record ProfileResponse(
    Guid Id,
    string Email,
    string FullName,
    bool IsActive,
    DateTime CreatedAtUtc,
    DateTime? LastLoginAtUtc,
    IReadOnlyCollection<string> Roles);

public sealed record UpdateProfileRequest(
    [Required, MinLength(2), MaxLength(150)] string FullName);

public sealed record ChangePasswordRequest(
    [Required, MaxLength(128)] string CurrentPassword,
    [Required, MinLength(8), MaxLength(128)] string NewPassword);

