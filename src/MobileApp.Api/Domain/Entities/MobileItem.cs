namespace MobileApp.Api.Domain.Entities;

/// <summary>
/// Sample user-owned resource demonstrating strict ownership (IDOR prevention).
/// </summary>
public sealed class MobileItem
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid OwnerUserId { get; set; }

    public ApplicationUser OwnerUser { get; set; } = null!;

    public string Title { get; set; } = string.Empty;

    public string? Notes { get; set; }

    public bool IsCompleted { get; set; }

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

