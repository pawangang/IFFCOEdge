using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MobileApp.Api.DTOs;
using MobileApp.Api.Infrastructure.Security;

namespace MobileApp.Api.Tests;

public sealed class PortalAuthIntegrationTests
{
    private sealed class FakeOraclePortalAuthService : IOraclePortalAuthService
    {
        private static readonly PortalUserDetailsDto SampleUser = new(
            Valid: 1,
            UserId: "900123",
            MobileNo: "9876543210",
            PartyName: "Pawan Gangwar",
            State: "UP",
            Fo: "FO-LKO-01",
            FromPeriod: "01-11-2026",
            UptoPeriod: "11-12-2026",
            OfficeZone: "North Zone",
            Email: "pawan.11gangwar@gmail.com");

        public Task<PortalUserDetailsDto?> AuthenticateAsync(
            string userId,
            string password,
            CancellationToken cancellationToken = default)
        {
            if (userId == "900123" && password == "ValidPortalPass!1")
            {
                return Task.FromResult<PortalUserDetailsDto?>(SampleUser);
            }

            return Task.FromResult<PortalUserDetailsDto?>(null);
        }

        public Task<PortalUserDetailsDto?> GetUserDetailsAsync(
            string userId,
            CancellationToken cancellationToken = default)
        {
            return Task.FromResult<PortalUserDetailsDto?>(userId == "900123" ? SampleUser : null);
        }
    }

    private static HttpClient CreateClientWithFakeOracle(ApiWebApplicationFactory factory)
    {
        return factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<IOraclePortalAuthService>();
                services.AddScoped<IOraclePortalAuthService, FakeOraclePortalAuthService>();
            });
        }).CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost")
        });
    }

    [Fact]
    public async Task PortalLogin_WithValidOracleCredentials_ReturnsTokensAndDetails()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateClientWithFakeOracle(factory);

        var response = await client.PostAsJsonAsync("/api/v1/portal-auth/login", new PortalLoginRequest(
            "900123",
            "ValidPortalPass!1",
            "android-pixel-1",
            "Pixel 9"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<PortalLoginResponse>();
        Assert.NotNull(body);
        Assert.False(string.IsNullOrWhiteSpace(body.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(body.RefreshToken));
        Assert.Equal("Bearer", body.TokenType);
        Assert.Equal(1, body.Details.Valid);
        Assert.Equal("900123", body.Details.UserId);
        Assert.Equal("Pawan Gangwar", body.Details.PartyName);
        Assert.Equal("9876543210", body.Details.MobileNo);
        Assert.Equal("UP", body.Details.State);
        Assert.Equal("FO-LKO-01", body.Details.Fo);
        Assert.Equal("North Zone", body.Details.OfficeZone);
        Assert.Equal("pawan.11gangwar@gmail.com", body.Details.Email);
    }

    [Fact]
    public async Task PortalLogin_WithInvalidCredentials_ReturnsUnauthorized()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateClientWithFakeOracle(factory);

        var response = await client.PostAsJsonAsync("/api/v1/portal-auth/login", new PortalLoginRequest(
            "900123",
            "WrongPassword",
            "android-pixel-1",
            "Pixel 9"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PortalMe_WithoutToken_ReturnsUnauthorized()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateClientWithFakeOracle(factory);

        var response = await client.GetAsync("/api/v1/portal-auth/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PortalMe_AfterLoginAndRefresh_ReturnsAuthenticatedUserDetails()
    {
        using var factory = new ApiWebApplicationFactory();
        using var client = CreateClientWithFakeOracle(factory);

        var loginRes = await client.PostAsJsonAsync("/api/v1/portal-auth/login", new PortalLoginRequest(
            "900123",
            "ValidPortalPass!1",
            "ios-device-99",
            "iPhone 16"));
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);

        var loginBody = await loginRes.Content.ReadFromJsonAsync<PortalLoginResponse>();
        Assert.NotNull(loginBody);

        // Fetch details after login using AccessToken
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", loginBody.AccessToken);
        var meRes = await client.GetAsync("/api/v1/portal-auth/me");
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);

        var me = await meRes.Content.ReadFromJsonAsync<PortalUserDetailsDto>();
        Assert.NotNull(me);
        Assert.Equal("900123", me.UserId);
        Assert.Equal("FO-LKO-01", me.Fo);
        Assert.Equal("North Zone", me.OfficeZone);

        // Rotate refresh token and ensure new access token still fetches details
        client.DefaultRequestHeaders.Authorization = null;
        var refreshRes = await client.PostAsJsonAsync("/api/v1/portal-auth/refresh", new RefreshTokenRequest(
            loginBody.RefreshToken,
            "ios-device-99"));
        Assert.Equal(HttpStatusCode.OK, refreshRes.StatusCode);

        var refreshed = await refreshRes.Content.ReadFromJsonAsync<PortalLoginResponse>();
        Assert.NotNull(refreshed);
        Assert.NotEqual(loginBody.RefreshToken, refreshed.RefreshToken);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", refreshed.AccessToken);
        var meAfterRefreshRes = await client.GetAsync("/api/v1/portal-auth/me");
        Assert.Equal(HttpStatusCode.OK, meAfterRefreshRes.StatusCode);
    }
}
