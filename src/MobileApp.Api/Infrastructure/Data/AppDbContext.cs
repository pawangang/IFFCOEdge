using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.Options;

namespace MobileApp.Api.Infrastructure.Data;

/// <summary>
/// Application EF Core DbContext designed to be portable across SQLite (local dev)
/// and Oracle Cloud Database (production).
/// </summary>
public sealed class AppDbContext : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid>
{
    private readonly string? _defaultSchema;

    public AppDbContext(
        DbContextOptions<AppDbContext> options,
        IOptions<DatabaseOptions>? dbOptions = null,
        IConfiguration? configuration = null) : base(options)
    {
        if (dbOptions is not null && configuration is not null &&
            dbOptions.Value.Provider.Trim().Equals("Oracle", StringComparison.OrdinalIgnoreCase))
        {
            _defaultSchema = DatabaseServiceExtensions.ResolveOracleSchema(dbOptions.Value, configuration);
        }
    }

    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<MobileItem> MobileItems => Set<MobileItem>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        if (!string.IsNullOrWhiteSpace(_defaultSchema))
        {
            builder.HasDefaultSchema(_defaultSchema);
        }

        // Explicit uppercase-safe table names compatible with both SQLite and Oracle
        builder.Entity<ApplicationUser>(entity =>
        {
            entity.ToTable("APP_USERS");
            entity.Property(u => u.FullName).HasMaxLength(150).IsRequired();
            entity.Property(u => u.IsActive).IsRequired();
            entity.Property(u => u.CreatedAtUtc).IsRequired();
        });

        builder.Entity<IdentityRole<Guid>>(entity => entity.ToTable("APP_ROLES"));
        builder.Entity<IdentityUserRole<Guid>>(entity => entity.ToTable("APP_USER_ROLES"));
        builder.Entity<IdentityUserClaim<Guid>>(entity => entity.ToTable("APP_USER_CLAIMS"));
        builder.Entity<IdentityUserLogin<Guid>>(entity => entity.ToTable("APP_USER_LOGINS"));
        builder.Entity<IdentityRoleClaim<Guid>>(entity => entity.ToTable("APP_ROLE_CLAIMS"));
        builder.Entity<IdentityUserToken<Guid>>(entity => entity.ToTable("APP_USER_TOKENS"));

        builder.Entity<RefreshToken>(entity =>
        {
            entity.ToTable("REFRESH_TOKENS");
            entity.HasKey(x => x.Id);

            entity.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            entity.Property(x => x.TokenFamilyId).HasMaxLength(64).IsRequired();
            entity.Property(x => x.DeviceId).HasMaxLength(128).IsRequired();
            entity.Property(x => x.DeviceName).HasMaxLength(150).IsRequired();
            entity.Property(x => x.CreatedByIp).HasMaxLength(64);
            entity.Property(x => x.RevocationReason).HasMaxLength(200);
            entity.Property(x => x.ReplacedByTokenHash).HasMaxLength(128);

            entity.HasIndex(x => x.TokenHash).IsUnique();
            entity.HasIndex(x => new { x.UserId, x.DeviceId });
            entity.HasIndex(x => x.TokenFamilyId);

            entity.HasOne(x => x.User)
                .WithMany(u => u.RefreshTokens)
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<MobileItem>(entity =>
        {
            entity.ToTable("MOBILE_ITEMS");
            entity.HasKey(x => x.Id);

            entity.Property(x => x.Title).HasMaxLength(200).IsRequired();
            entity.Property(x => x.Notes).HasMaxLength(2000);
            entity.Property(x => x.IsCompleted).IsRequired();
            entity.Property(x => x.CreatedAtUtc).IsRequired();
            entity.Property(x => x.UpdatedAtUtc).IsRequired();

            entity.HasIndex(x => new { x.OwnerUserId, x.CreatedAtUtc });

            entity.HasOne(x => x.OwnerUser)
                .WithMany(u => u.Items)
                .HasForeignKey(x => x.OwnerUserId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
