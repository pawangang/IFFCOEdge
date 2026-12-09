using System.ComponentModel.DataAnnotations;

namespace MobileApp.Api.DTOs;

public sealed record CreateItemRequest(
    [Required, MinLength(1), MaxLength(200)] string Title,
    [MaxLength(2000)] string? Notes);

public sealed record UpdateItemRequest(
    [Required, MinLength(1), MaxLength(200)] string Title,
    [MaxLength(2000)] string? Notes,
    bool IsCompleted);

public sealed record MobileItemResponse(
    Guid Id,
    string Title,
    string? Notes,
    bool IsCompleted,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc);

