using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using MobileApp.Api.DTOs;

namespace MobileApp.Api.Tests;

public sealed class SecurityIntegrationTests
{
    private static HttpClient CreateHttpsClient(ApiWebApplicationFactory factory)
    {
        var client = factory.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost")
        });
        return client;
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsHealthyAndSecurityHeaders()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
    }

    [Fact]
    public async Task ProtectedEndpoints_WithoutToken_ReturnUnauthorized()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        var profileResponse = await client.GetAsync("/api/v1/profile/me");
        var itemsResponse = await client.GetAsync("/api/v1/items");

        Assert.Equal(HttpStatusCode.Unauthorized, profileResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, itemsResponse.StatusCode);
    }

    [Fact]
    public async Task Register_And_AccessProfileAndItems_Works()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        var registerReq = new RegisterRequest(
            "alice@example.com",
            "StrongPass!123",
            "Alice Mobile",
            "device-alice-1",
            "Pixel 9");

        var registerRes = await client.PostAsJsonAsync("/api/v1/auth/register", registerReq);
        Assert.Equal(HttpStatusCode.Created, registerRes.StatusCode);

        var auth = await registerRes.Content.ReadFromJsonAsync<AuthTokenResponse>();
        Assert.NotNull(auth);
        Assert.False(string.IsNullOrWhiteSpace(auth.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(auth.RefreshToken));

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);

        var profileRes = await client.GetAsync("/api/v1/profile/me");
        Assert.Equal(HttpStatusCode.OK, profileRes.StatusCode);
        var profile = await profileRes.Content.ReadFromJsonAsync<ProfileResponse>();
        Assert.Equal("alice@example.com", profile?.Email);

        var createItemRes = await client.PostAsJsonAsync(
            "/api/v1/items",
            new CreateItemRequest("Buy groceries", "Milk and coffee"));
        Assert.Equal(HttpStatusCode.Created, createItemRes.StatusCode);

        var itemsRes = await client.GetAsync("/api/v1/items");
        Assert.Equal(HttpStatusCode.OK, itemsRes.StatusCode);
        var items = await itemsRes.Content.ReadFromJsonAsync<List<MobileItemResponse>>();
        Assert.NotNull(items);
        Assert.Single(items);
        Assert.Equal("Buy groceries", items[0].Title);
    }

    [Fact]
    public async Task RefreshToken_Rotation_And_ReuseDetection_RevokesFamily()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        var registerRes = await client.PostAsJsonAsync("/api/v1/auth/register", new RegisterRequest(
            "bob@example.com",
            "StrongPass!123",
            "Bob Mobile",
            "device-bob-1",
            "iPhone 16"));
        Assert.Equal(HttpStatusCode.Created, registerRes.StatusCode);

        var initialAuth = await registerRes.Content.ReadFromJsonAsync<AuthTokenResponse>();
        Assert.NotNull(initialAuth);

        // First legitimate refresh rotates token1 -> token2
        var refresh1Res = await client.PostAsJsonAsync("/api/v1/auth/refresh", new RefreshTokenRequest(
            initialAuth.RefreshToken,
            "device-bob-1"));
        Assert.Equal(HttpStatusCode.OK, refresh1Res.StatusCode);

        var rotatedAuth = await refresh1Res.Content.ReadFromJsonAsync<AuthTokenResponse>();
        Assert.NotNull(rotatedAuth);
        Assert.NotEqual(initialAuth.RefreshToken, rotatedAuth.RefreshToken);

        // Replaying old token1 must fail AND revoke the whole token family
        var replayRes = await client.PostAsJsonAsync("/api/v1/auth/refresh", new RefreshTokenRequest(
            initialAuth.RefreshToken,
            "device-bob-1"));
        Assert.Equal(HttpStatusCode.Unauthorized, replayRes.StatusCode);

        // Even the newer token2 must now be rejected because reuse was detected
        var compromisedRes = await client.PostAsJsonAsync("/api/v1/auth/refresh", new RefreshTokenRequest(
            rotatedAuth.RefreshToken,
            "device-bob-1"));
        Assert.Equal(HttpStatusCode.Unauthorized, compromisedRes.StatusCode);
    }

    [Fact]
    public async Task Items_AreScopedToOwner_PreventingIdor()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        // Register User A
        var resA = await client.PostAsJsonAsync("/api/v1/auth/register", new RegisterRequest(
            "usera@example.com", "StrongPass!123", "User A", "dev-a", "iOS"));
        Assert.Equal(HttpStatusCode.Created, resA.StatusCode);
        var authA = await resA.Content.ReadFromJsonAsync<AuthTokenResponse>();

        // Create item as User A
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", authA!.AccessToken);
        var createRes = await client.PostAsJsonAsync("/api/v1/items", new CreateItemRequest("Secret Note", "Private"));
        Assert.Equal(HttpStatusCode.Created, createRes.StatusCode);
        var createdItem = await createRes.Content.ReadFromJsonAsync<MobileItemResponse>();

        // Register User B
        client.DefaultRequestHeaders.Authorization = null;
        var resB = await client.PostAsJsonAsync("/api/v1/auth/register", new RegisterRequest(
            "userb@example.com", "StrongPass!123", "User B", "dev-b", "Android"));
        Assert.Equal(HttpStatusCode.Created, resB.StatusCode);
        var authB = await resB.Content.ReadFromJsonAsync<AuthTokenResponse>();

        // User B tries to read, update, and delete User A's item
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", authB!.AccessToken);
        var getRes = await client.GetAsync($"/api/v1/items/{createdItem!.Id}");
        var putRes = await client.PutAsJsonAsync($"/api/v1/items/{createdItem.Id}", new UpdateItemRequest("Hacked", null, true));
        var delRes = await client.DeleteAsync($"/api/v1/items/{createdItem.Id}");

        Assert.Equal(HttpStatusCode.NotFound, getRes.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, putRes.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, delRes.StatusCode);
    }

    [Fact]
    public async Task AdminEndpoint_ForRegularUser_ReturnsForbidden()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        var res = await client.PostAsJsonAsync("/api/v1/auth/register", new RegisterRequest(
            "regular@example.com", "StrongPass!123", "Regular User", "dev-reg", "Android"));
        Assert.Equal(HttpStatusCode.Created, res.StatusCode);
        var auth = await res.Content.ReadFromJsonAsync<AuthTokenResponse>();

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth!.AccessToken);
        var adminRes = await client.GetAsync("/api/v1/admin/users");

        Assert.Equal(HttpStatusCode.Forbidden, adminRes.StatusCode);
    }

    [Fact]
    public async Task AuthRateLimiter_BlocksExcessiveLoginAttempts()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateHttpsClient(factory);

        HttpStatusCode? lastStatus = null;
        for (var i = 0; i < 12; i++)
        {
            var res = await client.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(
                "nonexistent@example.com",
                "WrongPass!123",
                "dev-ratelimit",
                "Test Device"));
            lastStatus = res.StatusCode;
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, lastStatus);
    }
}

