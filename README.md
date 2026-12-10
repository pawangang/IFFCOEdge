# MobileApp Secure .NET 10 Web API

A production-hardened ASP.NET Core 10 Web API designed for Mobile Apps (iOS, Android, Flutter, React Native), configured to run immediately with **SQLite** in local development and switch seamlessly to **Oracle Cloud Autonomous Database** when you are ready.

## Security Features Included

- **Short-Lived JWT Access Tokens (`15 min`) + Opaque Rotating Refresh Tokens (`14 days`)**
  - Refresh tokens are stored in the database **only as SHA-256 hashes** (`REFRESH_TOKENS.TokenHash`).
  - **Device binding**: each refresh token is bound to `DeviceId` and `DeviceName`.
  - **Token reuse detection**: replaying a previously rotated/revoked refresh token immediately revokes the entire token family.
- **ASP.NET Core Identity Hardening**
  - PBKDF2 password hashing, strong password requirements (length >= 8, upper/lower/digit/symbol).
  - Account lockout after 5 failed login attempts (15-minute lockout).
  - Role-based access control (`User`, `Admin`).
- **IDOR (Insecure Direct Object Reference) Protection**
  - `/api/v1/items` strictly scopes every query, update, and delete to `OwnerUserId == User.GetRequiredUserId()`.
- **Rate Limiting & Brute-Force Protection**
  - Strict `auth` fixed-window limiter (10 req/min per IP) on `/api/v1/auth/register`, `/login`, `/refresh`, `/logout`.
  - Global sliding-window limiter (100 req/min per authenticated user or IP) returning RFC 9457 `429 ProblemDetails` + `Retry-After`.
- **Transport, Headers & Error Hardening**
  - HTTPS redirection + HSTS (non-Development).
  - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy`, `Cache-Control: no-store` on auth routes).
  - Kestrel `Server` header disabled and 1 MB request body limit enforced.
  - Global `IExceptionHandler` returning RFC 9457 `ProblemDetails` with `traceId` (no stack trace leaks in Production).
  - Optional constant-time `X-Api-Key` client gate (`MobileSecurity:RequireClientApiKey`).

---

## Project Structure

- `src/MobileApp.Api` — Web API project
  - `Controllers/AuthController.cs` — Register, Login, Refresh, Logout, Logout-All, Active Sessions
  - `Controllers/ProfileController.cs` — Profile retrieval/update & Password change
  - `Controllers/ItemsController.cs` — User-scoped CRUD resource example
  - `Controllers/AdminController.cs` — `[Authorize(Roles = "Admin")]` example
  - `Infrastructure/Data/AppDbContext.cs` — Portable EF Core schema (`APP_USERS`, `REFRESH_TOKENS`, `MOBILE_ITEMS`)
  - `Infrastructure/Data/DatabaseServiceExtensions.cs` — `"Sqlite"` / `"Oracle"` provider switcher
  - `Infrastructure/Security/TokenService.cs` — JWT + rotating refresh token engine
- `tests/MobileApp.Api.Tests` — Automated HTTP integration tests

---

## Run Locally (SQLite)

```powershell
cd src/MobileApp.Api
dotnet run
```

In Development, OpenAPI & Scalar interactive docs are available at:
- `https://localhost:<port>/scalar/v1` (or `http://localhost:<port>/scalar/v1`)
- Health check: `GET /health`

Run automated integration tests:

```powershell
dotnet test
```

---

## Switch to Oracle Cloud Database Later

The project already includes `Oracle.EntityFrameworkCore` (`10.23.26400`) and Oracle-compatible table/column definitions.

### 1. Download Your Oracle Cloud Wallet (for Autonomous Database mTLS)
1. In **Oracle Cloud Console -> Autonomous Database -> DB Connection**, download the **Client Credentials (Wallet)** zip.
2. Extract it to a secure folder on your server or dev machine (e.g., `C:\secure\oracle-wallet` or `/etc/oracle/wallet`).
   - *Never commit the Wallet folder or passwords to Git.*

### 2. Configure Secrets Safely (Do Not Put Real Passwords in `appsettings.json`)

The API supports both **Wallet/mTLS** (`ConnectionStrings:Oracle`) and **TCP TNS Descriptor** (`ConnectionString:DataConnection` + optional `ConnectionString:SchemaName` / `Database:OracleSchema`) connection strings.

For local development with **User Secrets**:

```powershell
cd src/MobileApp.Api
dotnet user-secrets init
dotnet user-secrets set "Database:Provider" "Oracle"
# Option A: TCP / TNS Descriptor (no Wallet required when on VCN/VPN)
dotnet user-secrets set "ConnectionString:DataConnection" "User Id=<USER>;Password=<YOUR_PASSWORD>;Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=<HOST>)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=<SERVICE_NAME>)));"
dotnet user-secrets set "Database:OracleSchema" "" # Optional default schema

# Option B: Oracle Autonomous Database Wallet (mTLS)
# dotnet user-secrets set "Database:OracleWalletPath" "C:\secure\oracle-wallet"
# dotnet user-secrets set "ConnectionStrings:Oracle" "User Id=ADMIN;Password=<YOUR_ORACLE_PASSWORD>;Data Source=<YOUR_DB_SERVICE>_high;"

dotnet user-secrets set "Jwt:SigningKey" "<GENERATE_A_RANDOM_64_CHAR_SECRET_KEY>"
```

For Production, set the equivalent environment variables (`Database__Provider=Oracle`, `Database__OracleWalletPath=...`, `ConnectionStrings__Oracle=...`, `Jwt__SigningKey=...`).

### 3. Generate & Apply Oracle EF Core Migrations (Recommended for Production)

When switching to Oracle for the first time, generate migrations against Oracle and review the SQL script before running in Production:

```powershell
dotnet tool install --global dotnet-ef
cd src/MobileApp.Api
dotnet ef migrations add InitialOracleSchema --output-dir Infrastructure/Data/Migrations
dotnet ef database update
```

> **Note:** Set `"Database:AutoMigrateOnStartup": false` in Production `appsettings.Production.json` and run `dotnet ef migrations script --idempotent` during CI/CD deployments.

---

## Mobile Client Integration Best Practices

1. **Secure Token Storage**: Store `accessToken` in memory (or secure storage) and `refreshToken` **only** in iOS Keychain / Android EncryptedSharedPreferences / Keystore (`flutter_secure_storage` or `expo-secure-store`).
2. **Consistent `deviceId`**: Generate and persist a random UUID per app installation on the device and pass the same `deviceId` to `/login` and `/refresh`.
3. **Automatic Refresh Interceptor**: When an API call returns `401 Unauthorized`, call `POST /api/v1/auth/refresh` once (with mutex/lock so concurrent requests don't race and trigger reuse detection!), save the rotated `refreshToken`, and retry the failed request.
4. **TLS & Certificate Pinning**: Always use HTTPS in production and consider TLS public-key pinning in your mobile HTTP client.

