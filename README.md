# Paseto-Auth

Spring Boot API that issues and validates **PASETO v4.local** tokens, with **login / refresh / logout**, **JPA-backed users** (BCrypt passwords), **stored refresh tokens** (rotation + server-side revocation), and Spring Security including **`@PreAuthorize`** on admin routes.

## Requirements

- **Java 21** (matches `pom.xml`)
- **Maven 3.9+** (or use the Maven Wrapper if you add one)

## Quick start

From the project root:

```bash
mvn spring-boot:run
```

The app listens on **http://localhost:8080** by default (Spring Boot default). To use another port:

```bash
mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=9090
```

### Build and run the JAR

```bash
mvn -q -DskipTests package
java -jar target/paseto-local-auth-1.0.0-SNAPSHOT.jar
```

### Run tests

```bash
mvn test
```

## Configuration

Settings live in `src/main/resources/application.properties`. Important values:

| Item | Property / env | Notes |
|------|----------------|--------|
| PASETO signing key | `PASETO_LOCAL_SECRET_KEY` (env) or `paseto.local.secret-key` | **256-bit (32-byte) key, Base64-encoded.** For production, set the env var (e.g. `openssl rand -base64 32`). A dev default exists in the file so the app starts without the env var. |
| Database | `spring.datasource.*` | Default: **H2 in-memory**. Point to PostgreSQL or another DB in production. |
| Token TTL | `app.auth.access-token-ttl`, `app.auth.refresh-token-ttl` | Defaults: `15m`, `7d`. |

### Default users (development)

When the database is empty, `UserDataInitializer` seeds:

| Username | Password | Role |
|----------|----------|------|
| `demo` | `demo` | `USER` |
| `admin` | `admin` | `ADMIN` |
| `Sharmi` | `Password` | `USER` |

Passwords are stored with **BCrypt**. Replace with real user management for production.

**PowerShell example (generate a PASETO key and run):**

```powershell
$env:PASETO_LOCAL_SECRET_KEY = [Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))
mvn spring-boot:run
```

## API overview

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/auth/login` | None | JSON `{"username":"...","password":"..."}` → access + refresh tokens. |
| `POST` | `/api/auth/refresh` | None | JSON `{"refreshToken":"..."}`. **Rotates** the refresh token: the previous refresh token is **revoked** server-side. |
| `POST` | `/api/auth/logout` | None | JSON `{"refreshToken":"..."}` → revokes that refresh token (`204 No Content`). |
| `GET` | `/api/me` | **Bearer access token** | `USER` or `ADMIN`. Returns subject and claims. |
| `GET` | `/api/admin/status` | **Bearer access token** | **`ADMIN` only** (`@PreAuthorize("hasRole('ADMIN')")`). |
| `POST` | `/api/paseto/token` | None | Mints a token with arbitrary claims (dev/debug; **restrict in production**). |
| `POST` | `/api/paseto/validate` | None | Validates a token (JSON `{"token":"v4.local..."}` or `Authorization: Bearer ...`). |

Protected routes expect:

```http
Authorization: Bearer <access-token>
```

### Example: login then call `/api/me`

Login (returns JSON with `accessToken` and `refreshToken`):

```bash
curl -s -X POST http://localhost:8080/api/auth/login -H "Content-Type: application/json" -d "{\"username\":\"demo\",\"password\":\"demo\"}"
```

Then call `/api/me` with the access token:

```bash
curl -s http://localhost:8080/api/me -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

Replace `YOUR_ACCESS_TOKEN` with the value from the login response.

## Refresh tokens

- Each refresh token payload includes a **`jti`**; a row is stored in **`refresh_tokens`** so the server can **revoke** it.
- **Refresh** issues a new pair and **marks the old refresh as revoked** (rotation).
- **Logout** revokes the refresh token you send.

## Logging

Logs use grep-friendly `event=` prefixes, for example:

- `event=auth.login.success` / `event=auth.login.failure`
- `event=auth.refresh.success`, `event=auth.logout`
- `event=auth.bearer.invalid`, `event=auth.access_denied`, `event=auth.required` (debug)

## Rate limiting and brute-force protection

**Not implemented** in this repository. In production or interviews, typical mitigations include **per-IP / per-user limits** (e.g. [Bucket4j](https://github.com/bucket4j/bucket4j) or an API gateway), **account lockout** or exponential backoff after failed logins, **CAPTCHA** on login, and **WAF** / edge rules.

## Security notes

- Seeded users and open **`/api/paseto/*`** endpoints are for **local development** only.
- Use a strong, unique `PASETO_LOCAL_SECRET_KEY` in any shared or production environment, and never commit real secrets to Git.

## License

No license is specified in this repository; add one if you intend to share or reuse the code publicly.
