using Microsoft.AspNetCore.Identity;

namespace MobileApp.Api.Domain.Entities;

/// <summary>
/// Application user stored in ASP.NET Core Identity.
/// </summary>
public sealed class ApplicationUser : IdentityUser<Guid>
{
    public string FullName { get; set; } = string.Empty;

    public bool IsActive { get; set; } = true;

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public DateTime? LastLoginAtUtc { get; set; }

    public ICollection<RefreshToken> RefreshTokens { get; set; } = new List<RefreshToken>();

    public ICollection<MobileItem> Items { get; set; } = new List<MobileItem>();
}

