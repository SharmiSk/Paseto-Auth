# Paseto-Auth

Spring Boot API that issues and validates **PASETO v4.local** tokens, with login/refresh flows and Spring Security protecting selected routes.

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
|------|------------------|--------|
| PASETO signing key | `PASETO_LOCAL_SECRET_KEY` (env) or `paseto.local.secret-key` | **256-bit (32-byte) key, Base64-encoded.** For production, set the env var (e.g. `openssl rand -base64 32`). A dev default exists in the file so the app starts without the env var. |
| Demo login | `app.auth.demo.username` / `password` / `role` | Default: `demo` / `demo` / `USER`. **Demo only**—replace with real users and password hashing for production. |
| Token TTL | `app.auth.access-token-ttl`, `app.auth.refresh-token-ttl` | Defaults: `15m`, `7d`. |

**PowerShell example (generate a key and run):**

```powershell
$env:PASETO_LOCAL_SECRET_KEY = [Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))
mvn spring-boot:run
```

## API overview

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/auth/login` | None | Body: `{"username":"demo","password":"demo"}` → access + refresh tokens. |
| `POST` | `/api/auth/refresh` | None | Body: `{"refreshToken":"..."}` → new token pair. |
| `GET` | `/api/me` | **Bearer access token** | Returns current subject and claims. |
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

## Security notes

- Demo credentials and the open **`/api/paseto/*`** helpers are for learning and local development only.
- Use a strong, unique `PASETO_LOCAL_SECRET_KEY` in any shared or production environment, and never commit real secrets to Git.

## License

No license is specified in this repository; add one if you intend to share or reuse the code publicly.
