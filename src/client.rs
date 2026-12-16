// @oagen-ignore-file
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{AUTHORIZATION, RETRY_AFTER, USER_AGENT},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::credentials::{CredentialSnapshot, Credentials, StaticKeyCredentials};
use crate::error::{ApiError, Error};
use crate::transport::{HttpRequest, HttpResponse, SharedTransport, TransportError};

/// Per-request retry/idempotency policy. Override via [`RequestOptions::strategy`].
///
/// Stripe-style: callers can opt into stronger guarantees (or weaker — `Once`)
/// without reaching for the client-level `max_retries` knob. When unset, the
/// SDK applies its default policy: HTTP-safe methods (GET/HEAD/OPTIONS) and
/// requests carrying an `Idempotency-Key` header are retried on 429/5xx with
/// exponential backoff + jitter; everything else is sent once.
#[derive(Debug, Clone)]
pub enum RequestStrategy {
    /// Send the request exactly once. Never auto-retry.
    Once,
    /// Send with the given idempotency key. Auto-retry up to the client's
    /// configured `max_retries`. The WorkOS API currently deduplicates on the
    /// key only for audit log event creation (`POST /audit_logs/events`);
    /// other endpoints accept the header but do not deduplicate.
    Idempotent(String),
    /// Retry up to `max_attempts` total times on 429/5xx with no inter-attempt
    /// sleep. Only safe for idempotent operations.
    Retry { max_attempts: u32 },
    /// Retry up to `max_attempts` total times on 429/5xx using exponential
    /// backoff. When `jitter` is true (recommended), each sleep is scaled by
    /// a uniform random factor in `[0.5, 1.5)` to avoid thundering herds.
    ExponentialBackoff { max_attempts: u32, jitter: bool },
}

impl RequestStrategy {
    fn max_attempts(&self, client_default: u32) -> u32 {
        match self {
            Self::Once => 1,
            Self::Idempotent(_) => client_default.saturating_add(1),
            Self::Retry { max_attempts } | Self::ExponentialBackoff { max_attempts, .. } => {
                *max_attempts
            }
        }
    }

    fn idempotency_key(&self) -> Option<&str> {
        match self {
            Self::Idempotent(k) => Some(k.as_str()),
            _ => None,
        }
    }

    fn jitter(&self) -> bool {
        matches!(self, Self::ExponentialBackoff { jitter: true, .. })
            || matches!(self, Self::Idempotent(_))
    }

    fn use_backoff(&self) -> bool {
        !matches!(self, Self::Retry { .. })
    }
}

/// Per-request overrides supplied to the `*_with_options` API methods.
///
/// All fields are optional; an empty `RequestOptions` is equivalent to the
/// default behaviour. Construct via [`RequestOptions::new`] or
/// [`Default::default`] and chain the builder-style setters.
#[derive(Debug, Default, Clone)]
pub struct RequestOptions {
    /// Sent as the `Idempotency-Key` HTTP header. Stripe-style: pass the same
    /// key on a retry to make the request safe to repeat.
    pub idempotency_key: Option<String>,
    /// Additional headers merged on top of the client's default headers.
    /// Later entries override the same name from this list.
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional per-request retry policy. Overrides the client-level default
    /// when set; when unset the SDK applies safety-aware retries.
    pub strategy: Option<RequestStrategy>,
}

impl RequestOptions {
    /// Construct an empty [`RequestOptions`]. Equivalent to [`Default::default`].
    ///
    /// ```
    /// use workos::RequestOptions;
    /// let opts = RequestOptions::new().idempotency_key("ik_42");
    /// # let _ = opts;
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the `Idempotency-Key` header for this request. The WorkOS API
    /// currently honors the key only on audit log event creation
    /// (`POST /audit_logs/events`), where a retried request with the same key
    /// is deduplicated server-side. Other endpoints accept the header but do
    /// not deduplicate, so a retried mutation elsewhere can still create a
    /// duplicate.
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// Append an arbitrary header to this request. Later entries with the
    /// same name override earlier ones; entries here override the client's
    /// default headers when names collide.
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.extra_headers.push((name, value));
        self
    }

    /// Set a per-request [`RequestStrategy`]. Overrides the client-level
    /// retry policy for this single call. When the strategy is
    /// [`RequestStrategy::Idempotent`], the wrapped key is also sent as the
    /// `Idempotency-Key` header (overriding [`Self::idempotency_key`]).
    pub fn strategy(mut self, strategy: RequestStrategy) -> Self {
        self.strategy = Some(strategy);
        self
    }
}

/// Percent-encode reserved characters (`/`, `?`, `#`, spaces, etc.) in a URL
/// path segment per RFC 3986. Used by generated resource code to interpolate
/// dynamic path parameters. Empty segments and segments equal to `.` or `..`
/// are rejected by `build_request` at request-build time.
#[doc(hidden)]
pub fn path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Default base URL. Override via [`ClientBuilder::base_url`].
pub const DEFAULT_BASE_URL: &str = "https://api.workos.com";

/// Default request timeout (used by the built-in `reqwest` transport).
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default retry budget. Override via [`ClientBuilder::max_retries`]. The
/// workload identity token exchange always uses this value.
pub(crate) const DEFAULT_MAX_RETRIES: u32 = 3;

/// Default `User-Agent`. Override via [`ClientBuilder::user_agent`].
pub(crate) const DEFAULT_USER_AGENT: &str = concat!("workos-rust/", env!("CARGO_PKG_VERSION"));

/// Cheap-to-clone WorkOS API client.
///
/// All state (transport, base URL, default headers, retry budget) lives behind
/// an `Arc`, so cloning hands out a new handle to the same underlying client.
/// Clone freely across tasks and store one client per process.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

pub(crate) struct ClientInner {
    pub(crate) transport: SharedTransport,
    pub(crate) base_url: String,
    pub(crate) max_retries: u32,
    pub(crate) api_key: String,
    pub(crate) client_id: String,
    /// What [`Client::default_headers`] returns: `base_headers` plus the
    /// static `Authorization` header when the client has an API key.
    pub(crate) default_headers: HeaderMap,
    /// Headers every request starts from. Carries no `Authorization`; that
    /// comes from `credentials`, resolved before each HTTP attempt.
    base_headers: HeaderMap,
    credentials: Arc<dyn Credentials>,
    /// `true` when the client was built with [`ClientBuilder::credentials`].
    /// `credentials` cannot answer that: it is always set, to a static-key
    /// value when the builder was given none.
    credentials_supplied: bool,
    session_jwks: OnceLock<crate::helpers::JwksHelper>,
}

/// Builder for [`Client`]. Construct via [`Client::builder`] and chain the
/// setter methods; finalize with [`Self::build`] (panics on invalid headers)
/// or [`Self::try_build`] (returns [`Error::Builder`] instead).
#[derive(Default)]
pub struct ClientBuilder {
    api_key: Option<String>,
    client_id: Option<String>,
    base_url: Option<String>,
    timeout: Option<Duration>,
    max_retries: Option<u32>,
    user_agent: Option<String>,
    transport: Option<SharedTransport>,
    credentials: Option<Arc<dyn Credentials>>,
}

impl Client {
    /// Construct a new client with the given API key and default settings.
    ///
    /// Requires either the `native-tls` or `rustls-tls` feature (the latter is
    /// default-on). For custom transports use [`Client::builder`] with
    /// [`ClientBuilder::transport`].
    #[cfg(any(feature = "native-tls", feature = "rustls-tls"))]
    pub fn new(api_key: impl Into<String>) -> Self {
        Self::builder().api_key(api_key).build()
    }

    /// Begin building a client with custom configuration.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    pub(crate) async fn request_with_query_opts<P: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        params: &P,
        opts: Option<&RequestOptions>,
    ) -> Result<R, Error> {
        let req = self.build_request(method.clone(), path, Some(params), None::<&()>, opts)?;
        self.send(req, method, opts).await
    }

    pub(crate) async fn request_with_body_opts<P: Serialize, B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        params: &P,
        body: Option<&B>,
        opts: Option<&RequestOptions>,
    ) -> Result<R, Error> {
        let req = self.build_request(method.clone(), path, Some(params), body, opts)?;
        self.send(req, method, opts).await
    }

    /// POST/PUT a JSON body and deserialize the response.
    pub(crate) async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<R, Error> {
        let req = self.build_request(method.clone(), path, None::<&()>, Some(body), None)?;
        self.send(req, method, None).await
    }

    /// POST/PUT/DELETE/GET that does not deserialize a response body.
    pub(crate) async fn request_empty<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(), Error> {
        let req = self.build_request(method.clone(), path, None::<&()>, body, None)?;
        self.send_no_body(req, method, None).await
    }

    /// Variant of [`Self::request_with_query_opts`] that discards the response
    /// body. Used for endpoints whose OpenAPI schema declares no response
    /// content (DELETE, etc.).
    pub(crate) async fn request_with_query_opts_empty<P: Serialize>(
        &self,
        method: Method,
        path: &str,
        params: &P,
        opts: Option<&RequestOptions>,
    ) -> Result<(), Error> {
        let req = self.build_request(method.clone(), path, Some(params), None::<&()>, opts)?;
        self.send_no_body(req, method, opts).await
    }

    /// Variant of [`Self::request_with_body_opts`] that discards the response
    /// body.
    pub(crate) async fn request_with_body_opts_empty<P: Serialize, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        params: &P,
        body: Option<&B>,
        opts: Option<&RequestOptions>,
    ) -> Result<(), Error> {
        let req = self.build_request(method.clone(), path, Some(params), body, opts)?;
        self.send_no_body(req, method, opts).await
    }

    /// Public base URL — needed by URL-builder helpers (AuthKit, SSO, JWKS).
    pub fn base_url(&self) -> &str {
        &self.inner.base_url
    }

    /// Configured `client_id` (empty if not set). Used by helpers.
    pub fn client_id(&self) -> &str {
        &self.inner.client_id
    }

    /// Configured API key (empty if not set, and always empty for a client
    /// built with [`ClientBuilder::credentials`]). Used by helpers that send
    /// it as `client_secret` in OAuth flows.
    pub fn api_key(&self) -> &str {
        &self.inner.api_key
    }

    /// The API key, for a request that sends it as the OAuth `client_secret`.
    /// `method` names the calling method in the error.
    ///
    /// `Ok(None)` for a client with no API key and no credentials, such as a
    /// public client running a PKCE flow: the request carries no secret. A
    /// client built with [`ClientBuilder::credentials`] has no API key to
    /// send, so it gets an [`Error::Builder`] before any request is made and
    /// before any token is fetched.
    pub(crate) fn client_secret(&self, method: &str) -> Result<Option<&str>, Error> {
        if !self.inner.api_key.is_empty() {
            return Ok(Some(&self.inner.api_key));
        }
        if self.inner.credentials_supplied {
            return Err(Error::Builder(format!(
                "{method} needs an API key: this request sends it as the client secret. \
                 A client that authenticates with workload identity has no API key, \
                 so use a client built with one for this call."
            )));
        }
        Ok(None)
    }

    /// Shared transport handle — exposed for helper modules that issue
    /// requests outside the standard API base URL (e.g. JWKS fetch).
    pub fn transport(&self) -> SharedTransport {
        self.inner.transport.clone()
    }

    /// Default headers (Authorization, User-Agent) — helpers building requests
    /// against the API base URL should attach these.
    ///
    /// A client built with [`ClientBuilder::credentials`] has no static
    /// `Authorization` header: its token is resolved before each request, so
    /// this map carries only the User-Agent.
    pub fn default_headers(&self) -> &HeaderMap {
        &self.inner.default_headers
    }

    /// Passwordless (magic-link) helper.
    pub fn passwordless(&self) -> crate::helpers::PasswordlessApi<'_> {
        crate::helpers::PasswordlessApi { client: self }
    }

    /// AuthKit helpers (URL builder, PKCE flows, device flow).
    pub fn authkit(&self) -> crate::helpers::AuthKitHelper<'_> {
        crate::helpers::AuthKitHelper { client: self }
    }

    /// SSO helpers (URL builder, PKCE flows, logout flow).
    pub fn sso_helpers(&self) -> crate::helpers::SsoHelper<'_> {
        crate::helpers::SsoHelper { client: self }
    }

    /// JWKS helper bound to this client's `client_id`.
    pub fn jwks(&self) -> crate::helpers::JwksHelper {
        crate::helpers::JwksHelper::from_client(self)
    }

    pub(crate) fn session_jwks(&self) -> &crate::helpers::JwksHelper {
        self.inner.session_jwks.get_or_init(|| self.jwks())
    }

    /// Construct a [`crate::helpers::SessionManager`] for an existing sealed
    /// session cookie.
    pub fn session<'a>(
        &'a self,
        sealed: impl Into<String>,
        password: impl Into<String>,
    ) -> crate::helpers::SessionManager<'a> {
        crate::helpers::SessionManager::new(Some(self), sealed, password)
    }

    fn build_request<P: Serialize, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: Option<&P>,
        body: Option<&B>,
        opts: Option<&RequestOptions>,
    ) -> Result<HttpRequest, Error> {
        validate_path(path)?;
        let mut url = format!("{}{}", self.inner.base_url, path);
        if let Some(p) = query {
            let qs = crate::query::encode_query(p)?;
            if !qs.is_empty() {
                let sep = if url.contains('?') { '&' } else { '?' };
                url.push(sep);
                url.push_str(&qs);
            }
        }

        // No `Authorization` here: `execute_with_retry` resolves it per attempt.
        let mut headers = self.inner.base_headers.clone();
        let body_bytes = if let Some(b) = body {
            let bytes = serde_json::to_vec(b).map_err(Error::from)?;
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            Some(Bytes::from(bytes))
        } else {
            None
        };

        if let Some(o) = opts {
            // RequestStrategy::Idempotent overrides any explicit idempotency_key.
            let strategy_key = o.strategy.as_ref().and_then(|s| s.idempotency_key());
            let key = strategy_key.or(o.idempotency_key.as_deref());
            if let Some(key) = key {
                let v = HeaderValue::from_str(key)
                    .map_err(|e| Error::Builder(format!("invalid idempotency key: {e}")))?;
                headers.insert(HeaderName::from_static("idempotency-key"), v);
            }
            for (name, value) in &o.extra_headers {
                headers.insert(name.clone(), value.clone());
            }
        }

        Ok(HttpRequest {
            method,
            url,
            headers,
            body: body_bytes,
        })
    }

    async fn send_no_body(
        &self,
        req: HttpRequest,
        method: Method,
        opts: Option<&RequestOptions>,
    ) -> Result<(), Error> {
        let resp = self.execute_with_retry(req, &method, opts).await?;
        let status = resp.status.as_u16();
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(Error::Api(Box::new(ApiError::from_response(
                status,
                &resp.headers,
                &resp.body,
            ))))
        }
    }

    async fn send<R: DeserializeOwned>(
        &self,
        req: HttpRequest,
        method: Method,
        opts: Option<&RequestOptions>,
    ) -> Result<R, Error> {
        let resp = self.execute_with_retry(req, &method, opts).await?;
        let status = resp.status.as_u16();
        if (200..300).contains(&status) {
            serde_json::from_slice::<R>(&resp.body).map_err(Error::from)
        } else {
            Err(Error::Api(Box::new(ApiError::from_response(
                status,
                &resp.headers,
                &resp.body,
            ))))
        }
    }

    async fn execute_with_retry(
        &self,
        req: HttpRequest,
        method: &Method,
        opts: Option<&RequestOptions>,
    ) -> Result<HttpResponse, Error> {
        // Resolve the effective retry policy for this request:
        //  - per-request strategy (`opts.strategy`) wins,
        //  - otherwise fall back to the client-level `max_retries` budget,
        //    only if the call is safe to repeat (idempotent method or carries
        //    an Idempotency-Key header).
        let strategy = opts.and_then(|o| o.strategy.clone());
        let has_idempotency_key = opts
            .map(|o| {
                o.strategy
                    .as_ref()
                    .is_some_and(|s| s.idempotency_key().is_some())
                    || o.idempotency_key.is_some()
            })
            .unwrap_or(false);
        let safe_method = is_safe_method(method);
        let auto_retry_allowed = safe_method || has_idempotency_key;
        let max_attempts = match &strategy {
            Some(s) => s.max_attempts(self.inner.max_retries),
            None => {
                if auto_retry_allowed {
                    self.inner.max_retries.saturating_add(1)
                } else {
                    1
                }
            }
        };
        let use_backoff = strategy.as_ref().is_none_or(|s| s.use_backoff());
        let jitter = strategy.as_ref().map(|s| s.jitter()).unwrap_or(true);

        // An `Authorization` header supplied through `RequestOptions` keeps
        // its precedence over the client's credentials (the SSO profile call
        // sends the end user's access token this way). Such a request is
        // sent as built and is never recovered.
        let per_request_auth = req.headers.contains_key(AUTHORIZATION);
        // One 401 recovery per logical request. Set once and never cleared,
        // however many transport retries follow.
        let mut recovery_used = false;

        let mut attempt: u32 = 0;
        loop {
            // Resolve before every attempt, so a retry never sends an expired
            // token. A failure here is terminal: it is returned as it is and
            // never retried as a network error.
            let snapshot = if per_request_auth {
                None
            } else {
                Some(self.inner.credentials.resolve().await?)
            };
            let mut result = self.send_attempt(&req, snapshot.as_ref()).await;

            if let (Some(used), Ok(resp)) = (&snapshot, &result)
                && resp.status == StatusCode::UNAUTHORIZED
                && used.recoverable
                && !recovery_used
            {
                // Invalidate the generation this attempt used, never "the
                // current one", then resend the same request once. The resend
                // does not count against the retry budget and does not wait
                // for a backoff. The body is `Bytes`, so it is always
                // replayable.
                recovery_used = true;
                self.inner.credentials.invalidate(used.generation);
                let fresh = self.inner.credentials.resolve().await?;
                result = self.send_attempt(&req, Some(&fresh)).await;
            }

            match result {
                Ok(resp) => {
                    let status = resp.status.as_u16();
                    let retryable = status == 429 || (500..=599).contains(&status);
                    let attempts_used = attempt + 1;
                    if retryable && attempts_used < max_attempts {
                        let delay = match retry_after(&resp.headers) {
                            Some(d) => d,
                            None if use_backoff => backoff_delay(attempt + 1, jitter),
                            None => Duration::from_millis(0),
                        };
                        attempt += 1;
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    let attempts_used = attempt + 1;
                    if e.is_retryable() && attempts_used < max_attempts {
                        let delay = if use_backoff {
                            backoff_delay(attempt + 1, jitter)
                        } else {
                            Duration::from_millis(0)
                        };
                        attempt += 1;
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(Error::Network(e));
                }
            }
        }
    }

    /// Send one HTTP attempt with the snapshot's headers set on a copy of the
    /// request. Snapshot headers overwrite headers of the same name.
    async fn send_attempt(
        &self,
        req: &HttpRequest,
        snapshot: Option<&CredentialSnapshot>,
    ) -> Result<HttpResponse, TransportError> {
        let mut attempt = req.clone();
        if let Some(snapshot) = snapshot {
            for (name, value) in &snapshot.headers {
                attempt.headers.insert(name.clone(), value.clone());
            }
        }
        self.inner.transport.execute(attempt).await
    }
}

/// Reject segments that could retarget a request during URL normalization.
fn validate_path(path: &str) -> Result<(), Error> {
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        // WHATWG URL parsers also normalize percent-encoded dot segments;
        // encoding the dots as %2E would not prevent traversal.
        if segment.is_empty()
            || [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"]
                .iter()
                .any(|dot| segment.eq_ignore_ascii_case(dot))
        {
            return Err(Error::Builder(
                "invalid path segment: empty or dot segment".into(),
            ));
        }
    }
    Ok(())
}

fn is_safe_method(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Longest time the retry loop will sleep on a server-supplied `Retry-After`.
/// Larger values are clamped so a misbehaving server or proxy cannot park the
/// calling task for hours.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Parse a `Retry-After` header value into a [`Duration`]. Supports the
/// integer-seconds form; HTTP-date is left to upstream callers (the API
/// uses seconds in practice). The result is clamped to [`MAX_RETRY_AFTER`].
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?;
    raw.trim()
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s).min(MAX_RETRY_AFTER))
}

pub(crate) fn backoff_delay(attempt: u32, jitter: bool) -> Duration {
    let base_ms: u64 = 100;
    let capped = base_ms.saturating_mul(1u64 << attempt.min(6));
    let bounded = capped.min(5_000);
    if !jitter {
        return Duration::from_millis(bounded);
    }
    // Equal-jitter strategy: half deterministic + uniform up to the other half.
    // Prevents thundering-herd retries when many clients hit the same 429.
    let half = bounded / 2;
    // If the OS CSPRNG is unavailable, fall back to the deterministic half:
    // jitter is a scheduling nicety, not a security boundary.
    let mut bytes = [0u8; 8];
    let rand_part = match crate::helpers::util::random_bytes(&mut bytes) {
        Ok(()) => u64::from_le_bytes(bytes) % (half + 1),
        Err(_) => 0,
    };
    Duration::from_millis(half + rand_part)
}

impl ClientBuilder {
    /// Set the API key (sent as `Authorization: Bearer <key>`).
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    /// Set the OAuth client ID. Used by AuthKit / SSO helpers and embedded
    /// in OAuth-flow request bodies via `inferFromClient`.
    pub fn client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = Some(id.into());
        self
    }

    /// Override the API base URL. Defaults to [`DEFAULT_BASE_URL`]; mostly
    /// useful for tests with a local mock server.
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    /// Per-request timeout for the built-in `reqwest` transport. Custom
    /// transports manage their own timeouts.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Maximum number of retries on retryable failures (default 3). Only
    /// applies to GET/HEAD/OPTIONS or requests carrying an idempotency key —
    /// see [`crate::RequestStrategy`] for per-request control.
    pub fn max_retries(mut self, max: u32) -> Self {
        self.max_retries = Some(max);
        self
    }

    /// Override the `User-Agent` header (default `"workos-rust/<version>"`).
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    /// Plug in a custom HTTP transport. Disables the default `reqwest` impl.
    pub fn transport(mut self, transport: SharedTransport) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Authenticate with a [`Credentials`] object instead of an API key, for
    /// example [`crate::WorkloadIdentityCredentials`].
    ///
    /// The credentials are resolved before every HTTP attempt. When the API
    /// answers `401` to a token they supplied, that token is invalidated and
    /// the request is resent once with a new one.
    ///
    /// Setting both this and a non-empty [`Self::api_key`] is a configuration
    /// error, reported by [`Self::try_build`]. A client built with credentials
    /// never sends an API key and never falls back to one.
    pub fn credentials(mut self, credentials: impl Credentials + 'static) -> Self {
        self.credentials = Some(Arc::new(credentials));
        self
    }

    /// Build the client. Without an explicit [`ClientBuilder::transport`] one
    /// of the bundled transport features (`rustls-tls`, enabled by default, or
    /// `native-tls`) must be enabled.
    ///
    /// # Panics
    ///
    /// Panics if the API key or user-agent string cannot be turned into an
    /// HTTP header value (e.g. it contains control bytes), or if both an API
    /// key and [`Self::credentials`] are set. Use [`Self::try_build`] to
    /// surface those failures as errors instead.
    ///
    /// Also panics in the condition that the `Panics` section of
    /// [`Self::try_build`] gives.
    pub fn build(self) -> Client {
        // Re-use the validating path and unwrap unconditionally; previously
        // we accepted invalid header bytes silently and produced a client
        // that emitted unauthenticated requests. The behaviour is preserved
        // here only when the values *are* valid; invalid bytes panic.
        match self.try_build() {
            Ok(c) => c,
            Err(e) => panic!("ClientBuilder::build: {e}"),
        }
    }

    /// Build the client, returning an [`Error::Builder`] if any caller-
    /// supplied value (API key, user-agent) cannot be encoded as an HTTP
    /// header, or if both an API key and [`Self::credentials`] are set.
    /// Prefer this over [`Self::build`] when the API key comes from untrusted
    /// input.
    ///
    /// # Panics
    ///
    /// Panics if no transport is set with [`Self::transport`] and `reqwest`
    /// cannot start its TLS backend. On Linux with the `rustls-tls` feature,
    /// that occurs when the system has no CA certificates.
    pub fn try_build(self) -> Result<Client, Error> {
        let api_key = self.api_key.unwrap_or_default();
        let timeout = self.timeout.unwrap_or(DEFAULT_TIMEOUT);
        if self.credentials.is_some() && !api_key.is_empty() {
            return Err(Error::Builder(
                "api_key and credentials are mutually exclusive: set one or the other".into(),
            ));
        }

        let ua = self.user_agent.as_deref().unwrap_or(DEFAULT_USER_AGENT);
        let v = HeaderValue::from_str(ua)
            .map_err(|e| Error::Builder(format!("invalid user-agent: {e}")))?;
        let mut base_headers = HeaderMap::new();
        base_headers.insert(USER_AGENT, v);

        // `default_headers` keeps the static `Authorization` header it has
        // always carried, because the accessor is public. Requests are built
        // from `base_headers` and authorized through `credentials`.
        let mut headers = base_headers.clone();
        let credentials_supplied = self.credentials.is_some();
        let credentials: Arc<dyn Credentials> = match self.credentials {
            Some(credentials) => credentials,
            None => {
                let authorization = if api_key.is_empty() {
                    None
                } else {
                    let v = HeaderValue::from_str(&format!("Bearer {api_key}"))
                        .map_err(|e| Error::Builder(format!("invalid API key: {e}")))?;
                    headers.insert(AUTHORIZATION, v.clone());
                    Some(v)
                };
                Arc::new(StaticKeyCredentials::new(authorization))
            }
        };

        let transport = self.transport.unwrap_or_else(|| default_transport(timeout));

        Ok(Client {
            inner: Arc::new(ClientInner {
                transport,
                base_url: self
                    .base_url
                    .unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
                max_retries: self.max_retries.unwrap_or(DEFAULT_MAX_RETRIES),
                api_key,
                client_id: self.client_id.unwrap_or_default(),
                default_headers: headers,
                base_headers,
                credentials,
                credentials_supplied,
                session_jwks: OnceLock::new(),
            }),
        })
    }
}

#[cfg(any(feature = "native-tls", feature = "rustls-tls"))]
fn default_transport(timeout: Duration) -> SharedTransport {
    Arc::new(crate::transport::ReqwestTransport::with_timeout(timeout))
}

#[cfg(not(any(feature = "native-tls", feature = "rustls-tls")))]
fn default_transport(_timeout: Duration) -> SharedTransport {
    panic!(
        "no HTTP transport configured: build with --features rustls-tls (or native-tls), \
         or supply one via ClientBuilder::transport(...)"
    );
}

#[cfg(test)]
mod tests {
    use super::{path_segment, retry_after, validate_path};
    use crate::Error;
    use http::{HeaderMap, HeaderValue, header::RETRY_AFTER};
    use std::time::Duration;

    #[test]
    fn retry_after_is_capped_at_sixty_seconds() {
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(RETRY_AFTER, HeaderValue::from_static(v));
            retry_after(&h)
        };
        assert_eq!(with("30"), Some(Duration::from_secs(30)));
        assert_eq!(with("60"), Some(Duration::from_secs(60)));
        assert_eq!(with("3600"), Some(Duration::from_secs(60)));
        assert_eq!(with("18446744073709551615"), Some(Duration::from_secs(60)));
        assert_eq!(with("soon"), None);
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }

    #[test]
    fn validate_path_rejects_empty_and_whatwg_dot_segments() {
        for segment in [
            "", ".", "..", "%2e", "%2E", ".%2e", ".%2E", "%2e.", "%2E.", "%2e%2e", "%2e%2E",
            "%2E%2e", "%2E%2E",
        ] {
            for path in [
                format!("/{segment}/b"),
                format!("/a/{segment}/b"),
                format!("/a/{segment}"),
            ] {
                assert!(
                    matches!(validate_path(&path), Err(Error::Builder(_))),
                    "should reject {path:?}"
                );
            }
        }
    }

    #[test]
    fn validate_path_accepts_normal_segments() {
        for path in [
            "/a/b",
            "/a/a.b/c",
            "/a/x%2Fy/b",
            "/a/%252e%252e/b",
            "/a/.../b",
            "/authorization/organizations/org_1/roles/admin/permissions",
            "/user_management/users/user_01ABC.x",
        ] {
            assert!(validate_path(path).is_ok(), "should accept {path:?}");
        }
    }

    #[test]
    fn path_segment_encoding_is_unchanged() {
        for segment in ["", ".", "..", "user_01ABC.x", "a-z_~"] {
            assert_eq!(path_segment(segment), segment);
        }
        assert_eq!(path_segment("%2e%2e"), "%252e%252e");
        assert_eq!(path_segment("/?# "), "%2F%3F%23%20");
    }
}
