# authkit-rs

`authkit` is an authentication library for Rust services built with axum. It owns authentication routes,
PostgreSQL tables, Redis session data, and permission guards. The host application owns configuration, connections,
server startup, and its other migrations.

## Install

Use SQLx 0.9, Redis 1.x, and axum 0.8. Their pool, connection-manager, and router types cross the library boundary.
After the release tag is published, use the Git dependency below.

```toml
[dependencies]
authkit = { git = "https://github.com/zazhedho/authkit-rs", tag = "v0.2.0" }
axum = { version = "0.8", features = ["http1", "json", "tokio"] }
redis = { version = "1", default-features = false, features = ["connection-manager", "tokio-comp"] }
sqlx = { version = "0.9.1", default-features = false, features = ["macros", "migrate", "postgres", "runtime-tokio", "tls-rustls-aws-lc-rs"] }
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread", "signal"] }
```

This consumer example uses a real `Kit` and compiles a SQLx query from the host crate. Its source is
`tests/consumer/src/main.rs`; replace that crate's local path dependency with the Git dependency above.

```rust
use std::error::Error;

use authkit::{Config, Kit, Registration};
use axum::Router;
use redis::aio::ConnectionManagerConfig;
use sqlx::postgres::PgPoolOptions;

fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://authkit@127.0.0.1:1/authkit")?;
    let redis = redis::Client::open("redis://127.0.0.1:1/0")?
        .get_connection_manager_lazy(ConnectionManagerConfig::new())?;
    let mut config = Config::new("authkit-consumer", "consumer-test-secret-long-enough-for-hs256");
    config.registration = Registration::Closed;
    let kit = Kit::new(config, pool, redis, None)?;
    let _router = Router::new()
        .nest("/api", kit.routes())
        .layer(kit.layer());

    let _ = authkit::role::USER;
    let _query = sqlx::query!(
        "SELECT id, note FROM consumer_records WHERE id = $1",
        1_i64
    );
    Ok(())
}
```

The final query uses the consumer check's `consumer_records` table. Replace it with the host's own query. The server
example below expects `DATABASE_URL`, `REDIS_URL`, `JWT_SECRET`, SMTP settings, and a `migrations/` directory. Run
authkit migrations before host migrations.

```rust
use std::{env, error::Error, net::SocketAddr, sync::Arc};

use authkit::{Config, Kit, SmtpMailer, SmtpOptions, SmtpTls};
use axum::{Router, http::StatusCode};
use redis::aio::ConnectionManagerConfig;
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let pool = PgPoolOptions::new()
        .connect(&env::var("DATABASE_URL")?)
        .await?;
    let redis = redis::Client::open(env::var("REDIS_URL")?)?
        .get_connection_manager_with_config(ConnectionManagerConfig::new())
        .await?;

    authkit::migrate(&pool).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let mut config = Config::new("example-service", env::var("JWT_SECRET")?);
    config.password_reset_url = Some(env::var("PASSWORD_RESET_URL")?);
    let mailer = SmtpMailer::new(SmtpOptions {
        host: env::var("SMTP_HOST")?,
        port: 587,
        username: Some(env::var("SMTP_USERNAME")?),
        password: Some(env::var("SMTP_PASSWORD")?),
        from: env::var("SMTP_FROM")?,
        tls: SmtpTls::StartTls,
        app_name: "Example Service".to_owned(),
    })?;
    let kit = Kit::new(config, pool, redis, Some(Arc::new(mailer)))?;

    let app = Router::new()
        .nest("/api", kit.routes())
        .layer(kit.layer())
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    kit.close().await;
    server?;
    Ok(())
}

async fn not_found(uri: axum::http::Uri) -> (StatusCode, String) {
    (StatusCode::NOT_FOUND, format!("No route for {uri}"))
}

async fn method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}
```

The host must serve with `ConnectInfo<SocketAddr>` as shown. Authkit uses the peer IP for rate limits and only trusts
`X-Forwarded-For` when that peer is in `Config::trusted_proxies`.

## Configuration

The library does not read environment variables. The host builds `Config` and passes its database pool, Redis
connection manager, and optional mailer to `Kit::new`.

| Setting | Default |
|---|---|
| `app_name`, `jwt_secret` | Required by `Config::new`; name cannot be blank and secret needs at least 32 characters |
| `registration` | `OpenWithOtp` |
| `password_reset_url` | `None`; required when a mailer is installed |
| `web_origin` | `None`; set to the browser's exact origin to enable cookie sessions |
| `trusted_proxies` | Empty |
| `access_ttl` | 15 minutes |
| `refresh_ttl` | 7 days |
| `session_max_ttl` | 30 days |
| `otp_ttl` | 5 minutes |
| `reset_ttl` | 15 minutes |
| `resend_cooldown` | 60 seconds |
| `limits.pair_failures`, `pair_window`, `pair_block` | 5 failures, 60 seconds, 5 minutes |
| `limits.email_failures`, `email_window`, `email_max_delay` | 5 failures, 15 minutes, 60 seconds |
| `limits.register_per_minute` | 5 |
| `limits.auth_per_minute` | 30 |

`Kit::new` rejects a blank app name, short JWT secret, invalid reset URL, missing mailer for `OpenWithOtp`, or a
mailer without a reset URL. `password_reset_url` must be an absolute HTTP or HTTPS URL without a fragment.
An invalid `web_origin` also fails setup.
`Registration::Open` lets anyone register an address they do not own and reveals which addresses are taken, so prefer
`OpenWithOtp`.

Redis is required for sessions, rate limits, OTP, and reset tokens. Use the newest stable server: authkit is tested with
Redis 8 and PostgreSQL 19, and cannot work with Redis older than 6.2. Set its `maxmemory-policy` to `noeviction`; evicted
keys can invalidate sessions and rate-limit state. Use `kit.ping()` from the host readiness check. If Redis goes down,
protected routes return 503. Authenticated requests check both Redis and PostgreSQL; a database failure returns 500.

Access tokens are checked against the current Redis session, PostgreSQL user, and auth version on every protected
request. Password or session changes revoke them immediately. Run only one refresh request at a time: reusing a refresh
token ends that session.
Authkit keeps up to 100 active sessions per user across bearer and cookie sessions. Creating another ends the
session with the earliest login time.

Password hashing uses a bounded number of workers. Requests that do not get a hashing permit within 5 seconds receive
the standard 503 service-unavailable response.

`TRUSTED_PROXIES` is not read by the library. Parse your proxy CIDRs into `config.trusted_proxies`. Leave the list empty
when requests connect directly. Behind an untrusted proxy, all clients share the proxy's IP for rate limits.

Login throttling can delay a legitimate user's access. Repeated wrong-password attempts against an email can trigger
the shared email delay, and repeated OTP requests can use that address's send quota. Existing sessions remain active.

## Routes

All routes below are mounted under `/api` and return the authkit response envelope. `POST /auth/register` returns 201;
role and user creation also return 201. Other successful routes return 200.

| Method and route | Access and availability |
|---|---|
| `POST /auth/register/otp` | Public; only with `OpenWithOtp` |
| `POST /auth/register` | Public; `Open` or `OpenWithOtp` |
| `POST /auth/login` | Public; returns bearer and refresh tokens |
| `POST /auth/web/login` | Public; requires the configured `web_origin` and sets a session cookie |
| `POST /auth/refresh` | Public; one refresh at a time per session |
| `POST /auth/password/forgot` | Public; only when a mailer is installed |
| `POST /auth/password/reset` | Public; only when a mailer is installed |
| `POST /auth/logout` | Signed in; ends the current session and clears the cookie when used |
| `GET /auth/me` | Signed in |
| `PUT /auth/me` | Signed in; updates the name |
| `PUT /auth/password` | Signed in; changes the password and issues a new session of the same kind |
| `GET /auth/sessions` | Signed in |
| `DELETE /auth/sessions/{id}` | Signed in; ends one session |
| `DELETE /auth/sessions` | Signed in; ends other sessions |
| `GET /users` | `users:list` |
| `POST /users` | `users:create` |
| `GET /users/{id}` | `users:view` |
| `PUT /users/{id}` | `users:update` |
| `DELETE /users/{id}` | `users:delete` |
| `GET /roles` | `roles:view` |
| `POST /roles` | `roles:create` |
| `GET /roles/{id}` | `roles:view` |
| `PUT /roles/{id}` | `roles:update` |
| `DELETE /roles/{id}` | `roles:delete` |
| `PUT /roles/{id}/permissions` | `roles:update`; replaces all permissions |
| `GET /permissions` | `roles:view` |

Common errors are 400 for invalid input or OTP/reset token, 401 for missing or invalid authentication, 403 for missing
permission, 409 for conflicts, and 429 for rate limits (`Retry-After` is set). If OTP is disabled, registering an
existing email returns 409. Deleting a user returns 200 even when Redis cannot revoke that user's sessions.

Unknown routes and unsupported methods are the host application's job. Configure `fallback` and
`method_not_allowed_fallback` on the host router, as in the setup example.

## Upgrading from v0.1.0

Add `web_origin: None` to `Config` struct literals to keep bearer-only authentication, or set it to enable browser
sessions. Handle `SetupError::InvalidWebOrigin` in exhaustive matches on `SetupError`.

## Browser sessions

Use a cookie session for browser pages served from the same origin as the API. Set
`config.web_origin = Some("https://app.example.com".to_owned())` to enable it. Pass `None` when the setting is unset.
An empty string fails setup. Use the exact browser origin, including any non-default port. Supply the scheme and host
without a path, trailing slash, query, or fragment. The host must serve the pages and API on that same origin. Keep
credentialed CORS disabled.

Send the same JSON credentials as `POST /auth/login` to `POST /auth/web/login`. Both routes share the same attempt
limits. The browser login requires exactly one matching `Origin` header before it counts an attempt. It sends the
`__Host-authkit` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, and `Max-Age` set to
`session_max_ttl` in seconds. The cookie has no `Domain` attribute.

Plain HTTP is limited to `http://localhost[:port]`. Use HTTPS for `127.0.0.1` and LAN addresses. On HTTP localhost,
the cookie is named `authkit` and omits `Secure`. Localhost ports share cookies, so two projects on different ports
overwrite each other's session cookie.

Protected requests use bearer authentication whenever an `Authorization` header is present. Otherwise they can use the
cookie. A proxy that adds an `Authorization: Basic …` header to cookie requests causes those requests to return 401.

The guard skips the `Origin` check on `GET` and `HEAD`. Keep those handlers read-only. For cookie-authenticated
requests using other methods, the guard requires exactly one matching `Origin` header. Missing or different origins
return 403. A WebSocket handshake is a `GET`. CORS does not apply, and a same-site sibling subdomain can initiate a
handshake that carries the session cookie. Require exactly one `Origin` matching `web_origin` in the WebSocket handler
before upgrading.

Send `Cache-Control: no-store` on authenticated API replies. Shared caches apply special restrictions to
`Authorization`, so cookie-authenticated replies need explicit cache controls.

Redis expires the session after `refresh_ttl` of inactivity (7 days by default) or `session_max_ttl` since login
(30 days by default). Browser login returns an empty success envelope and the cookie. The browser can keep making
requests with the same cookie until the session expires. Sign out with `POST /auth/logout`. Changing the password
revokes other sessions and renews the current session with a new cookie when a cookie authenticated the request.
Responses that set or clear the cookie use `Cache-Control: no-store`.

## Guards and permissions

Apply `signed_in()` to a private route group. Use `can(resource, action)` on routes that need a permission. The handler
can extract `Scope` and read `scope.user_id`, `scope.role`, or `scope.has(resource, action)`.

```rust
use authkit::{Scope, can, signed_in};
use axum::{Router, routing::{get, post}};

let private = Router::new()
    .route(
        "/",
        get(list)
            .route_layer(can("products", "list"))
            .merge(post(create).route_layer(can("products", "create"))),
    )
    .route_layer(signed_in());

async fn list(_: Scope) {}
async fn create(_: Scope) {}
```

System roles are recognized by fixed IDs. Their `name` values are fixed codes matching
`^[a-z][a-z0-9_-]{1,49}$`; `display_name` is free text. `superadmin` bypasses permission checks, `admin` starts with
all `users:*` permissions and `roles:view`, and `user` starts without permissions.

Add project permissions through the project's own migration. `resource` and `action` must be non-empty and neither may
contain `:`. This example adds two permissions and grants them to the fixed `admin` role:

```sql
INSERT INTO permissions (id, resource, action, description)
VALUES
    ('00000000-0000-0000-0000-000000000201', 'products', 'list', 'List products'),
    ('00000000-0000-0000-0000-000000000202', 'products', 'create', 'Create products');

INSERT INTO role_permissions (role_id, permission_id)
SELECT '00000000-0000-0000-0000-000000000002', id
FROM permissions
WHERE (resource, action) IN (('products', 'list'), ('products', 'create'))
ON CONFLICT DO NOTHING;
```

Then protect the matching route with `can("products", "create")` as above. Do not add permission-management endpoints;
new permission definitions come from migrations.

## Email

`Mailer` has `send_otp` and `send_password_reset`. `SmtpMailer` is the built-in implementation and supports STARTTLS,
TLS, or plaintext. Plaintext SMTP exposes OTP codes and password reset links to anyone who can read network traffic;
use it only inside a private network. Use STARTTLS or TLS for remote SMTP. A custom implementation can forward to the
provider already used by the host:

```rust
struct ProviderMailer {
    provider: ExistingMailProvider,
}

#[async_trait::async_trait]
impl authkit::Mailer for ProviderMailer {
    async fn send_otp(
        &self,
        to: &str,
        code: &str,
        ttl: std::time::Duration,
    ) -> Result<(), authkit::MailError> {
        self.provider.send_otp(to, code, ttl).await
            .map_err(|_| authkit::MailError::new("mail delivery failed"))
    }

    async fn send_password_reset(
        &self,
        to: &str,
        link: &str,
        ttl: std::time::Duration,
    ) -> Result<(), authkit::MailError> {
        self.provider.send_password_reset(to, link, ttl).await
            .map_err(|_| authkit::MailError::new("mail delivery failed"))
    }
}
```

`ExistingMailProvider` represents the host's mail client. Add `async-trait` to the host dependencies for this
implementation. Do not log OTPs, reset links, or recipient data.

## Development

Install SQLx CLI 0.9.1 with PostgreSQL, Rustls, and `sqlx.toml` support:

```bash
cargo install sqlx-cli --version 0.9.1 --locked --no-default-features --features rustls,postgres,sqlx-toml
```

`authkit` and its consumers keep separate SQLx macro metadata and migration histories. The host migration history uses
`_sqlx_migrations`; authkit uses `_authkit_migrations` in the same database.

| Command | Purpose |
|---|---|
| `make services-up` | Start local PostgreSQL and Redis |
| `make lint` | Check formatting and Clippy |
| `make test` | Run tests with PostgreSQL and Redis |
| `make sqlx-check` | Check embedded SQLx metadata |
| `make consumer-check` | Check the independent consumer crate offline and online |
| `cargo deny check` | Check dependency advisories, licenses, bans, and sources |

`compose.yaml` exposes PostgreSQL at `127.0.0.1:15433` and Redis at `127.0.0.1:16380`. Its Redis uses `noeviction`.
