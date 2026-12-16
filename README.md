# WorkOS Rust Library

The WorkOS Rust SDK provides async access to the WorkOS API from Rust applications. It uses `tokio`, ships with a default `reqwest` HTTP transport, and includes helpers for common WorkOS flows such as AuthKit, SSO, webhooks, sessions, JWKS, PKCE, and Vault local crypto.

## Documentation

- [WorkOS API Reference](https://workos.com/docs/reference)
- [Crate docs on docs.rs](https://docs.rs/workos)
- [Changelog](https://github.com/workos/workos-rust/blob/main/CHANGELOG.md)
- [V4 migration guide](https://github.com/workos/workos-rust/blob/main/docs/V4_MIGRATION_GUIDE.md), for the move from version 3 to version 4

## Installation

Requires Rust `1.88+` (edition 2024). The repository pins this via `rust-toolchain.toml`, so a fresh checkout will install the matching toolchain automatically when you run any `cargo` or `./script/ci` command under `rustup`.

```bash
cargo add workos
```

By default, the crate enables the bundled `reqwest` transport with `rustls-tls`. You can switch TLS backends or provide a custom HTTP transport; see [HTTP Transport](#http-transport).

## Quick Start

```rust
use workos::{Client, organizations::ListOrganizationsParams};

#[tokio::main]
async fn main() -> Result<(), workos::Error> {
    let client = Client::builder()
        .api_key(std::env::var("WORKOS_API_KEY").unwrap())
        .client_id(std::env::var("WORKOS_CLIENT_ID").unwrap())
        .build();

    let page = client
        .organizations()
        .list_organizations(ListOrganizationsParams::default())
        .await?;

    for org in page.data {
        println!("{}: {}", org.id, org.name);
    }

    Ok(())
}
```

For an API-key-only client with default settings:

```rust
let client = workos::Client::new(std::env::var("WORKOS_API_KEY").unwrap());
```

## Configuration

`Client::builder()` supports:

| Method            | Description                                                         |
| ----------------- | ------------------------------------------------------------------- |
| `.api_key(_)`     | WorkOS secret key (`sk_...`), required for authenticated API calls. |
| `.client_id(_)`   | WorkOS Client ID, required for AuthKit, SSO, and JWKS helpers.      |
| `.base_url(_)`    | Override the API host. Defaults to `https://api.workos.com`.        |
| `.timeout(_)`     | Per-request timeout. Defaults to 30 seconds.                        |
| `.max_retries(_)` | Retry budget for `429` and `5xx` responses. Defaults to 3.          |
| `.user_agent(_)`  | Override the `User-Agent` header.                                   |
| `.transport(_)`   | Plug in a custom `HttpTransport`.                                   |
| `.credentials(_)` | Authenticate without an API key; see [Workload Identity](#workload-identity). |

`build()` panics if the supplied API key or user-agent contains bytes that aren't valid in an HTTP header, or if both `.api_key(_)` and `.credentials(_)` are set. Use `.try_build()` to surface those failures as `Err(workos::Error::Builder(_))` instead — useful when the API key comes from untrusted input.

The client is cheap to clone and can be shared across handlers and tasks.

## Workload Identity

A workload that runs on a platform which issues it an identity token (GitHub Actions, GCP and AWS) can call WorkOS without a stored API key. The SDK exchanges the platform's token for a short-lived WorkOS access token, caches it, refreshes it shortly before it expires, and exchanges once more if the API answers `401`.

Add `workos` and the provider crate for your platform:

```bash
cargo add workos
cargo add workos-workload-identity-github-actions   # GitHub Actions
cargo add workos-workload-identity-gcp              # GCP
cargo add workos-workload-identity-aws              # AWS
```

The providers are separate crates, not Cargo features of `workos`. Each one depends on `workos` for the `IdentityTokenProvider` trait, so a feature such as `workos = { features = ["gcp"] }` would be a dependency cycle.

Build the credentials and pass them to the client in place of an API key:

```rust
use workos::{Client, WorkloadIdentityCredentials};
use workos_workload_identity_github_actions::github_actions;

let credentials = WorkloadIdentityCredentials::builder()
    .client_id("client_01...")                        // the M2M application
    .environment_id("environment_01...")              // optional; see below
    .identity_token_provider(github_actions())
    .build()?;

let client = Client::builder().credentials(credentials).try_build()?;
```

The SDK makes the audience of the identity token from the client ID: `urn:workos:client:<client_id>`. WorkOS sets that audience for the client and refuses a token for any other audience, so there is no setting for it. The SDK passes the audience to the provider, and each platform provider requests its token for that audience. The audience is not `https://api.workos.com`. That URL is the default `resource` of the exchange, which names the API the access token is for.

**GitHub Actions.** The workflow or job needs `permissions: id-token: write`.

```rust
use workos_workload_identity_github_actions::github_actions;

let provider = github_actions();
```

**GCP.** Uses the metadata server, so it works on Compute Engine, GKE, Cloud Run, Cloud Functions and App Engine.

```rust
use workos_workload_identity_gcp::gcp_metadata;

let provider = gcp_metadata();
```

**AWS.** Calls `sts:GetWebIdentityToken` with the AWS SDK's default credential chain. Pass a region, or `None` to use the one the AWS SDK resolves; the call needs a regional STS endpoint.

```rust
use workos_workload_identity_aws::aws_sts;

let provider = aws_sts(Some("us-east-1")).await?;
```

**Anything else.** `token_file` and `token_env` ship with `workos` and read the token again on every exchange. A closure works too, and it gets the audience as its argument:

```rust
use workos::{WorkloadIdentityCredentials, token_file};

// A file that another process writes, such as a sidecar or an earlier CI
// step that fetches a new token.
let from_file = WorkloadIdentityCredentials::builder()
    .client_id("client_01...")
    .identity_token_provider(token_file("/run/workos/identity-token"))
    .build()?;

// Or fetch it yourself. The argument is the audience of the client.
let from_callback = WorkloadIdentityCredentials::builder()
    .client_id("client_01...")
    .identity_token_provider(|audience: String| async move {
        let jwt = fetch_identity_token(&audience).await?;
        Ok::<_, std::io::Error>(jwt)
    })
    .build()?;
```

`token_file` and `token_env` do not use the audience. The process that writes the file or sets the variable must request the token for the audience of the client, `urn:workos:client:<client_id>`.

The server accepts an identity token for one exchange only. The SDK exchanges again about every four minutes, and if the file or the variable still holds the same token then, that exchange fails with `invalid_grant`. So use `token_file` and `token_env` for a source that something rewrites before each exchange, or for a job shorter than four minutes. The platform providers (GitHub Actions, GCP, AWS) fetch a new token every time.

The settings are builder methods. The credentials read no environment variable: every setting is passed in code.

| Builder method                 | Required | Default                                   |
| ------------------------------ | -------- | ----------------------------------------- |
| `.client_id(_)`                | yes      | none                                      |
| `.token_url(_)`                | no       | `https://signin.workos.com/oauth2/token`  |
| `.environment_id(_)`           | no       | none; the header is not sent              |
| `.scope(_)`                    | no       | none; the field is not sent               |
| `.resource(_)`                 | no       | `https://api.workos.com`                  |
| `.identity_token_provider(_)`  | yes      | none                                      |

The token URL defaults to `https://signin.workos.com/oauth2/token`, which serves every environment, so most callers do not set it. An empty string counts as not set. A token URL that is set must be an absolute `https` URL. The exchange request carries the workload's identity token and the response carries the access token, so `build()` refuses any other URL with `invalid_configuration`. That includes `http://localhost` and loopback addresses, and no setting turns the rule off. `build()` also refuses a URL that carries a user name or a password.

The environment ID is optional. The server binds a workload identity client to exactly one environment and takes the environment from that binding, so the `x-url-environment-id` header selects nothing. When an environment ID is set, the SDK sends it in that header on every API request as a safety check: a value that names a different environment is refused with `403 environment_mismatch`. When it is not set, or is empty, the header is not sent.

Nothing in the environment turns workload identity on, and there is no provider auto-detection.

Things to know:

- `.api_key(_)` and `.credentials(_)` are mutually exclusive. A client built with credentials never sends an API key, and a failing exchange is an error, never a fallback to a key.
- A failure surfaces as `workos::Error::WorkloadIdentity`. Its `code` is the OAuth error from the token endpoint (`invalid_grant`, `invalid_client`, `temporarily_unavailable`, ...) or one of `exchange_failed`, `invalid_response`, `provider_failed`, `invalid_configuration`; `hint` says what to check. Neither token ever appears in an error: where the token endpoint repeats the identity token it was sent, the error has `[redacted]` in its place.
- Cloning a `WorkloadIdentityCredentials` shares its token; share one instance between clients that use the same identity.
- The exchange needs a Tokio runtime and the bundled `reqwest` transport (the `rustls-tls` or `native-tls` feature). It runs on the runtime of the request that started it, so use one credentials instance from one long-lived runtime.
- Calls that send the API key as an OAuth `client_secret` still need a client built with `.api_key(_)`: the `authenticate_with_*` sign-in calls on `user_management()` (all but `authenticate_with_device_code`), the AuthKit and SSO `pkce_code_exchange` helpers, and session `refresh`.

## API Access

API resources are exposed as accessors on `Client`, for example:

```rust
client.organizations();
client.user_management();
client.sso();
client.webhooks();
client.audit_logs();
```

List endpoints return list-response types with a `data` vector and `list_metadata` cursors (a handful of endpoints return the generic `Page<T>`). The crate also exports `auto_paginate` for stream-based iteration.

Every API call returns `Result<_, workos::Error>`. The error type includes API errors, transport failures, decode errors, configuration errors, and helper-specific failures. It also provides predicates such as `is_unauthorized()`, `is_not_found()`, `is_rate_limited()`, and `is_server_error()`.

See the [crate docs](https://docs.rs/workos) for the full resource list, request and response types, pagination details, and helper APIs.

### Forward-compatible enums

Generated enums are `#[non_exhaustive]` and include a catch-all string variant — `Unknown(String)`, or `Unrecognized(String)` on the few enums where the API already defines a literal `unknown` value — for wire values the SDK doesn't recognize yet. WorkOS can add new enum values server-side without breaking deserialization for older SDK builds. Match defensively:

```rust
use workos::ConnectionType;

match connection.connection_type {
    ConnectionType::GoogleOAuth => { /* ... */ }
    ConnectionType::Unknown(raw) => {
        log::warn!("unknown connection type: {raw}");
    }
    _ => { /* ... */ }
}
```

The original wire string is preserved through round-trips: serializing an `Unknown("FooBar")` re-emits `"FooBar"` verbatim. Each enum also implements `Display`, `FromStr` (infallible), and `AsRef<str>` for ergonomic conversions.

## Per-Request Options

Each generated method has a `*_with_options` companion that takes a `RequestOptions`. Use it to pass additional headers, a per-request retry policy, or — on endpoints that support it — an idempotency key:

```rust
use workos::{RequestOptions, audit_logs::CreateEventParams};

let opts = RequestOptions::new().idempotency_key("51343ada-3f0f-4372-9d24-4d0b0dfba384");

let response = client
    .audit_logs()
    .create_event_with_options(
        CreateEventParams::new(workos::AuditLogEventIngestion {
            organization_id: "org_01EHZNVPK3SFK441A1RGBFSHRT".into(),
            event,
        }),
        Some(&opts),
    )
    .await?;
```

> [!NOTE]
> The WorkOS API currently honors `Idempotency-Key` only on the [Create Audit Log Event](https://workos.com/docs/reference/audit-logs/event) endpoint (`POST /audit_logs/events`). Other endpoints accept the header but do not deduplicate requests, so retrying any other mutation with the same key can still create a duplicate.

### Request strategies

For finer-grained control, attach a `RequestStrategy` to override the client's default retry behavior on a single call:

```rust
use workos::{RequestOptions, RequestStrategy};

// Send exactly once, regardless of `max_retries`:
let opts = RequestOptions::new().strategy(RequestStrategy::Once);

// Make a request retry-eligible by attaching an idempotency key (the key
// is also sent as the `Idempotency-Key` header; the server only
// deduplicates on audit log event creation — see the note above):
let opts = RequestOptions::new()
    .strategy(RequestStrategy::Idempotent("ik_42".into()));

// Custom retry budget with jitter:
let opts = RequestOptions::new().strategy(RequestStrategy::ExponentialBackoff {
    max_attempts: 5,
    jitter: true,
});
```

Variants: `Once`, `Idempotent(key)`, `Retry { max_attempts }`, `ExponentialBackoff { max_attempts, jitter }`.

## Errors

API errors carry structured metadata. Always log `request_id()` when reporting bugs to WorkOS:

```rust
match client.organizations().get_organization("org_missing").await {
    Ok(org) => println!("{org:?}"),
    Err(err) if err.is_not_found() => println!("not found"),
    Err(err) => {
        eprintln!(
            "API error {} (code={:?}, request_id={:?}): {}",
            err.status().unwrap_or(0),
            err.code(),
            err.request_id(),
            err.api().map(|a| a.message.as_str()).unwrap_or(""),
        );
        if let Some(after) = err.retry_after() {
            eprintln!("retry after {after:?}");
        }
    }
}
```

`err.api()` returns the full `ApiError` with the raw response headers and body for advanced debugging.

## Sensitive Fields

Fields that hold credentials or tokens — `password`, `client_secret`, `access_token`, `refresh_token`, `token`, `secret`, etc. — are typed as `workos::SecretString`. Their `Debug` representation prints `SecretString("<redacted>")` (and `Display` prints `<redacted>`), so secrets don't leak through logs, panic messages, or error reports. Read the underlying value with `.expose()` when you genuinely need it:

```rust
let token: &str = session.access_token.expose();
```

`SecretString` serializes transparently as a JSON string, so the wire format is unchanged. Constructors that accept a sensitive parameter take `impl Into<SecretString>` — passing a `String` or `&str` works without an explicit conversion.

## Retries

The client retries `429` and `5xx` responses (plus retryable transport errors) up to `max_retries` times — default `3` — with exponential backoff and equal-jitter. The `Retry-After` header is honored when present and supersedes the computed backoff. The client waits no more than 60 seconds for a `Retry-After` value.

To preserve at-most-once semantics for state-changing calls, only safe HTTP methods (`GET`/`HEAD`/`OPTIONS`) and requests carrying an `Idempotency-Key` are auto-retried. POST/PUT/PATCH/DELETE without an idempotency key are sent exactly once. Keep in mind that the server only deduplicates on audit log event creation, so a retried mutation on any other endpoint may be applied more than once even when a key is attached.

```rust
// Disable retries entirely for this client:
let client = workos::Client::builder()
    .api_key(std::env::var("WORKOS_API_KEY").unwrap())
    .max_retries(0)
    .build();
```

When creating audit log events, pair the request with an idempotency key (or `RequestStrategy::Idempotent`) so a redelivered request is processed exactly once on the server. For other mutations, prefer `RequestStrategy::Once` (the default for unsafe methods) and handle retries at the application level, since the server does not deduplicate them.

## Auto-Paging

Every cursor-paginated list endpoint generates a `*_auto_paging` companion that returns a `futures_util::Stream`, advancing the `after` cursor under the hood (non-paginated list endpoints that return a plain array have no companion):

```rust
use futures_util::TryStreamExt;
use workos::organizations::ListOrganizationsParams;

let all: Vec<workos::Organization> = client
    .organizations()
    .list_organizations_auto_paging(ListOrganizationsParams::default())
    .try_collect()
    .await?;
```

For custom paginated flows the crate also re-exports the lower-level `auto_paginate(fetch)` helper, which drives any `(after) -> Result<Page<T>, _>` closure to exhaustion.

## Helpers

The SDK includes hand-maintained helpers for:

- AuthKit and SSO URL builders, PKCE flows, token exchange, logout, and device authorization.
- Webhook signature verification.
- Sealed session cookies.
- Session cookie helpers that keep one sealed session in more than one cookie.
- JWKS fetching and URL construction.
- Vault key-value operations and optional local AES-GCM encryption.
- Public PKCE-only clients for browser or mobile flows that must not hold an API key.

## HTTP Transport

The default HTTP transport is `reqwest`, which is pulled in by the `rustls-tls` (default) or `native-tls` features. To use another client, share an existing request pipeline, or support environments such as WASM, disable default features and provide a `workos::transport::HttpTransport` implementation:

```toml
# Cargo.toml
workos = { version = "2", default-features = false }
```

```rust
let transport: workos::transport::SharedTransport = std::sync::Arc::new(MyTransport);

let client = workos::Client::builder()
    .api_key("sk_...")
    .transport(transport)
    .build();
```

Supported crate features:

| Feature      | Default | Description                                                                          |
| ------------ | ------- | ------------------------------------------------------------------------------------ |
| `rustls-tls` | yes     | Enables the bundled `reqwest` transport using `rustls` for TLS.                      |
| `native-tls` | no      | Enables the bundled `reqwest` transport using the platform native TLS stack.         |

### TLS root certificates

From version 4.0.1, the bundled transport uses `reqwest` 0.13. With the `rustls-tls` feature, `reqwest` 0.13 gets the root certificates from the trust store of the operating system. Version 4.0.0 and earlier versions use a bundled copy of the Mozilla root certificates.

On Linux, the system must have CA certificates. If it has none, `Client::new` and the `build` methods of `ClientBuilder` panic. The panic message contains `No CA certificates were loaded from the system`. Some container images, for example `debian:bookworm-slim`, have no CA certificates. Do one of these steps:

- Install the CA certificates in the image. For Debian and Ubuntu:

  ```dockerfile
  RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates
  ```

- Set the `SSL_CERT_FILE` environment variable to the path of a PEM file that contains the root certificates.

### A shared `reqwest` client

To use your `reqwest::Client` for the requests of the SDK, give it to `ReqwestTransport::from_client`:

```rust
let shared = reqwest::Client::new();
let transport: workos::transport::SharedTransport =
    std::sync::Arc::new(workos::transport::ReqwestTransport::from_client(shared));

let client = workos::Client::builder()
    .api_key("sk_...")
    .transport(transport)
    .build();
```

The client must come from `reqwest` 0.13, the version that the SDK uses from version 4.0.1. With a client from `reqwest` 0.12, the compiler gives `error[E0308]: mismatched types`. The [v4 migration guide](https://github.com/workos/workos-rust/blob/main/docs/V4_MIGRATION_GUIDE.md#7-dependencies) shows how to update.

## More Information

- [WorkOS Docs](https://workos.com/docs)
- [API Reference](https://workos.com/docs/reference)
- [Issues](https://github.com/workos/workos-rust/issues)

## License

MIT. See [LICENSE.txt](./LICENSE.txt).
