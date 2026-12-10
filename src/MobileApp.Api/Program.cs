using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using MobileApp.Api.Domain.Entities;
using MobileApp.Api.Infrastructure.Data;
using MobileApp.Api.Infrastructure.Middleware;
using MobileApp.Api.Infrastructure.Security;
using MobileApp.Api.Options;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

// Harden Kestrel: disable Server header and limit request body size
builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 1 * 1024 * 1024; // 1 MB
});

// Strongly-typed validated options
builder.Services
    .AddOptions<JwtOptions>()
    .Bind(builder.Configuration.GetSection(JwtOptions.SectionName))
    .ValidateDataAnnotations()
    .Validate(
        opts => builder.Environment.IsDevelopment() ||
                !opts.SigningKey.Contains("CHANGE_ME", StringComparison.OrdinalIgnoreCase),
        "Default development Jwt:SigningKey cannot be used outside Development.")
    .ValidateOnStart();

builder.Services
    .AddOptions<DatabaseOptions>()
    .Bind(builder.Configuration.GetSection(DatabaseOptions.SectionName))
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services
    .AddOptions<MobileSecurityOptions>()
    .Bind(builder.Configuration.GetSection(MobileSecurityOptions.SectionName))
    .ValidateDataAnnotations()
    .ValidateOnStart();

// Database (SQLite for local dev, Oracle Cloud DB ready when configured)
builder.Services.AddAppDatabase(builder.Configuration);

// ASP.NET Core Identity with strong password & lockout policy
builder.Services
    .AddIdentityCore<ApplicationUser>(options =>
    {
        options.User.RequireUniqueEmail = true;

        options.Password.RequiredLength = 8;
        options.Password.RequireDigit = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireNonAlphanumeric = true;

        options.Lockout.AllowedForNewUsers = true;
        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    })
    .AddRoles<IdentityRole<Guid>>()
    .AddEntityFrameworkStores<AppDbContext>()
    .AddDefaultTokenProviders();

// JWT Bearer authentication configured lazily via IOptions<JwtOptions>
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer();

builder.Services
    .AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<JwtOptions>, IHostEnvironment>((bearerOptions, jwtOptsAccessor, env) =>
    {
        var jwt = jwtOptsAccessor.Value;
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.SigningKey));

        bearerOptions.RequireHttpsMetadata = !env.IsDevelopment();
        bearerOptions.SaveToken = false;
        bearerOptions.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
    });

builder.Services.AddAuthorization();

// Application security services
builder.Services.AddScoped<ITokenService, TokenService>();
builder.Services.AddScoped<IOraclePortalAuthService, OraclePortalAuthService>();

// Rate limiting for brute-force protection and API abuse prevention
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.OnRejected = async (context, cancellationToken) =>
    {
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
        {
            context.HttpContext.Response.Headers.RetryAfter =
                ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
        }

        await context.HttpContext.Response.WriteAsJsonAsync(new ProblemDetails
        {
            Status = StatusCodes.Status429TooManyRequests,
            Title = "Too many requests",
            Detail = "Rate limit exceeded. Please slow down and try again shortly."
        }, cancellationToken);
    };

    options.AddFixedWindowLimiter("auth", limiter =>
    {
        limiter.PermitLimit = 10;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 0;
        limiter.AutoReplenishment = true;
    });

    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
    {
        var userId = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier);
        var partitionKey = !string.IsNullOrEmpty(userId)
            ? $"user:{userId}"
            : $"ip:{httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown"}";

        return RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey,
            _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = 100,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 4,
                QueueLimit = 0,
                AutoReplenishment = true
            });
    });
});

// Strict CORS policy (empty by default; native mobile apps do not need CORS)
var mobileSecurity = builder.Configuration.GetSection(MobileSecurityOptions.SectionName).Get<MobileSecurityOptions>()
                     ?? new MobileSecurityOptions();

builder.Services.AddCors(options =>
{
    options.AddPolicy("MobileWebPolicy", policy =>
    {
        if (mobileSecurity.AllowedCorsOrigins.Length > 0)
        {
            policy.WithOrigins(mobileSecurity.AllowedCorsOrigins)
                .WithMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                .WithHeaders("Authorization", "Content-Type", "X-Api-Key")
                .SetPreflightMaxAge(TimeSpan.FromMinutes(10));
        }
    });
});

// Error handling & validation
builder.Services.AddProblemDetails();
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();

builder.Services.AddControllers()
    .AddJsonOptions(options =>
    {
        options.JsonSerializerOptions.AllowTrailingCommas = false;
    });

// OpenAPI + Bearer JWT definition
builder.Services.AddOpenApi(options =>
{
    options.AddDocumentTransformer((document, context, cancellationToken) =>
    {
        document.Info.Title = "MobileApp Secure Web API";
        document.Info.Version = "v1";
        document.Info.Description = "Production-hardened .NET 10 Web API for Mobile Apps (SQLite local dev / Oracle Cloud DB ready).";

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes["Bearer"] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            In = ParameterLocation.Header,
            Description = "Enter your JWT access token."
        };

        return Task.CompletedTask;
    });
});

var app = builder.Build();

// Initialize database schema and default roles
await DbInitializer.InitializeAsync(app.Services);

app.UseExceptionHandler();

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseCors("MobileWebPolicy");
app.UseRateLimiter();
app.UseMiddleware<MobileClientMiddleware>();
app.UseAuthentication();
app.UseAuthorization();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference(options =>
    {
        options.Title = "MobileApp Secure API Docs";
    });
}

app.MapGet("/health", async (AppDbContext dbContext, CancellationToken ct) =>
{
    var canConnect = await dbContext.Database.CanConnectAsync(ct);
    return canConnect
        ? Results.Ok(new { status = "Healthy", utc = DateTime.UtcNow })
        : Results.Problem("Database connectivity check failed.", statusCode: StatusCodes.Status503ServiceUnavailable);
}).AllowAnonymous();

app.MapControllers();

app.Run();

public partial class Program;
