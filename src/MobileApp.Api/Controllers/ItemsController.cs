using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.DTOs;
using MobileApp.Api.Infrastructure.Data;
using MobileApp.Api.Infrastructure.Security;

namespace MobileApp.Api.Controllers;

/// <summary>
/// Example user-scoped mobile resource endpoints enforcing strict ownership (IDOR protection).
/// </summary>
[ApiController]
[Authorize]
[Route("api/v1/items")]
public sealed class ItemsController : ControllerBase
{
    private readonly AppDbContext _dbContext;

    public ItemsController(AppDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyCollection<MobileItemResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyCollection<MobileItemResponse>>> GetAll(
        CancellationToken cancellationToken)
    {
        var userId = User.GetRequiredUserId();
        var items = await _dbContext.MobileItems
            .AsNoTracking()
            .Where(i => i.OwnerUserId == userId)
            .OrderByDescending(i => i.CreatedAtUtc)
            .Select(i => new MobileItemResponse(
                i.Id,
                i.Title,
                i.Notes,
                i.IsCompleted,
                i.CreatedAtUtc,
                i.UpdatedAtUtc))
            .ToListAsync(cancellationToken);

        return Ok(items);
    }

    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(MobileItemResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<MobileItemResponse>> GetById(
        Guid id,
        CancellationToken cancellationToken)
    {
        var userId = User.GetRequiredUserId();
        var item = await _dbContext.MobileItems
            .AsNoTracking()
            .Where(i => i.Id == id && i.OwnerUserId == userId)
            .Select(i => new MobileItemResponse(
                i.Id,
                i.Title,
                i.Notes,
                i.IsCompleted,
                i.CreatedAtUtc,
                i.UpdatedAtUtc))
            .FirstOrDefaultAsync(cancellationToken);

        return item is null ? NotFound() : Ok(item);
    }

    [HttpPost]
    [ProducesResponseType(typeof(MobileItemResponse), StatusCodes.Status201Created)]
    public async Task<ActionResult<MobileItemResponse>> Create(
        [FromBody] CreateItemRequest request,
        CancellationToken cancellationToken)
    {
        var userId = User.GetRequiredUserId();
        var now = DateTime.UtcNow;

        var entity = new MobileItem
        {
            OwnerUserId = userId,
            Title = request.Title.Trim(),
            Notes = string.IsNullOrWhiteSpace(request.Notes) ? null : request.Notes.Trim(),
            IsCompleted = false,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };

        _dbContext.MobileItems.Add(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);

        var response = new MobileItemResponse(
            entity.Id,
            entity.Title,
            entity.Notes,
            entity.IsCompleted,
            entity.CreatedAtUtc,
            entity.UpdatedAtUtc);

        return CreatedAtAction(nameof(GetById), new { id = entity.Id }, response);
    }

    [HttpPut("{id:guid}")]
    [ProducesResponseType(typeof(MobileItemResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<MobileItemResponse>> Update(
        Guid id,
        [FromBody] UpdateItemRequest request,
        CancellationToken cancellationToken)
    {
        var userId = User.GetRequiredUserId();
        var entity = await _dbContext.MobileItems
            .FirstOrDefaultAsync(i => i.Id == id && i.OwnerUserId == userId, cancellationToken);

        if (entity is null)
        {
            return NotFound();
        }

        entity.Title = request.Title.Trim();
        entity.Notes = string.IsNullOrWhiteSpace(request.Notes) ? null : request.Notes.Trim();
        entity.IsCompleted = request.IsCompleted;
        entity.UpdatedAtUtc = DateTime.UtcNow;

        await _dbContext.SaveChangesAsync(cancellationToken);

        return Ok(new MobileItemResponse(
            entity.Id,
            entity.Title,
            entity.Notes,
            entity.IsCompleted,
            entity.CreatedAtUtc,
            entity.UpdatedAtUtc));
    }

    [HttpDelete("{id:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        var userId = User.GetRequiredUserId();
        var entity = await _dbContext.MobileItems
            .FirstOrDefaultAsync(i => i.Id == id && i.OwnerUserId == userId, cancellationToken);

        if (entity is null)
        {
            return NotFound();
        }

        _dbContext.MobileItems.Remove(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return NoContent();
    }
}

