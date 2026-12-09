// @oagen-ignore-file
//! Conformance cases WIF-01 to WIF-24. Each case ID is in the name of the
//! test that covers it.
//!
//! Everything runs against local mocks: one wiremock server for the token
//! endpoint and one for the API. Time-dependent cases use an injected clock
//! and retries use a zero-delay sleeper, so nothing waits on a real clock.
//! The cases for the attempt limit and the exchange deadline use a paused
//! Tokio clock and a transport that sends nothing.
//!
//! The SDK has no logging, so the "no token in a log line" half of WIF-17
//! has nothing to capture; the case asserts on error text instead.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::FutureExt;
use http::Method;
use serde_json::json;
use wiremock::matchers::{any, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;
use crate::helpers::{
    AuthKitPkceCodeExchangeParams, PublicClient, SessionData, SessionRefreshOptions,
    SsoPkceCodeExchangeParams, seal_session,
};
use crate::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use crate::{Client, RequestOptions};

const CLIENT_ID: &str = "client_wif_test";
/// The audience the SDK makes from `CLIENT_ID`.
const AUDIENCE: &str = "urn:workos:client:client_wif_test";
const ENVIRONMENT_ID: &str = "environment_wif_test";

// ---------------------------------------------------------------------------
// Mock token endpoint
// ---------------------------------------------------------------------------

/// One scripted answer from the token endpoint.
enum Reply {
    /// HTTP 200 with the next `access-N`. `expires_in` is left out of the
    /// body when `None`.
    Success { expires_in: Option<u64> },
    /// A literal response.
    Raw(ResponseTemplate),
}

fn oauth_error(code: &str) -> Reply {
    Reply::Raw(ResponseTemplate::new(400).set_body_json(json!({
        "error": code,
        "error_description": format!("description for {code}"),
    })))
}

fn status(code: u16) -> Reply {
    Reply::Raw(ResponseTemplate::new(code))
}

/// Plays the script, then answers every further POST with a success.
struct TokenResponder {
    script: Mutex<VecDeque<Reply>>,
    default_expires_in: Option<u64>,
    successes: AtomicUsize,
}

impl Respond for TokenResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let reply = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Reply::Success {
                expires_in: self.default_expires_in,
            });
        match reply {
            Reply::Raw(template) => template,
            Reply::Success { expires_in } => {
                let n = self.successes.fetch_add(1, Ordering::SeqCst) + 1;
                let mut body =
                    json!({ "access_token": format!("access-{n}"), "token_type": "Bearer" });
                if let Some(seconds) = expires_in {
                    body["expires_in"] = json!(seconds);
                }
                ResponseTemplate::new(200).set_body_json(body)
            }
        }
    }
}

struct TokenEndpoint {
    server: MockServer,
}

impl TokenEndpoint {
    /// Every exchange succeeds with `expires_in: 300`.
    async fn start() -> Self {
        Self::scripted(Vec::new()).await
    }

    /// The script first, then successes with `expires_in: 300`.
    async fn scripted(script: Vec<Reply>) -> Self {
        Self::with(script, Some(300)).await
    }

    async fn with(script: Vec<Reply>, default_expires_in: Option<u64>) -> Self {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(TokenResponder {
                script: Mutex::new(script.into()),
                default_expires_in,
                successes: AtomicUsize::new(0),
            })
            .mount(&server)
            .await;
        Self { server }
    }

    fn url(&self) -> String {
        format!("{}/oauth2/token", self.server.uri())
    }

    async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }

    /// The exchange count: POSTs the endpoint received.
    async fn count(&self) -> usize {
        self.requests().await.len()
    }

    /// The decoded form of each exchange, in order.
    async fn forms(&self) -> Vec<HashMap<String, String>> {
        self.requests()
            .await
            .iter()
            .map(|request| {
                url::form_urlencoded::parse(&request.body)
                    .into_owned()
                    .collect()
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Mock API
// ---------------------------------------------------------------------------

/// Answers with the scripted statuses, then with `then` forever.
struct ApiResponder {
    script: Mutex<VecDeque<u16>>,
    then: u16,
}

impl Respond for ApiResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let status = self.script.lock().unwrap().pop_front().unwrap_or(self.then);
        if status == 200 {
            return ResponseTemplate::new(200).set_body_json(json!({
                "object": "list",
                "data": [],
                "list_metadata": { "before": null, "after": null },
            }));
        }
        // `Retry-After: 0` keeps the client's own retry loop from sleeping.
        ResponseTemplate::new(status)
            .insert_header("retry-after", "0")
            .set_body_json(json!({ "message": "scripted failure" }))
    }
}

struct Api {
    server: MockServer,
}

impl Api {
    /// Every request succeeds.
    async fn start() -> Self {
        Self::scripted(&[], 200).await
    }

    async fn scripted(script: &[u16], then: u16) -> Self {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ApiResponder {
                script: Mutex::new(script.iter().copied().collect()),
                then,
            })
            .mount(&server)
            .await;
        Self { server }
    }

    async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }

    /// The `Authorization` header of each attempt, in order.
    async fn bearers(&self) -> Vec<String> {
        self.requests()
            .await
            .iter()
            .map(|request| header(request, "authorization").unwrap_or_default())
            .collect()
    }
}

fn header(request: &Request, name: &str) -> Option<String> {
    request
        .headers
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
}

// ---------------------------------------------------------------------------
// Credentials, clients, clock, providers
// ---------------------------------------------------------------------------

/// A provider that returns `assertion` and counts its calls.
fn provider(
    assertion: &'static str,
    calls: &Arc<AtomicUsize>,
) -> impl IdentityTokenProvider + 'static {
    let calls = calls.clone();
    move |_: String| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move { Ok::<_, ProviderError>(assertion.to_owned()) }
    }
}

/// The fixture credentials: the case list's client ID and environment ID, a
/// callback returning `assertion-1`, and no real sleep between exchange
/// attempts.
///
/// The mock token endpoint is plain HTTP, which `build` refuses. Every
/// builder that is given a mock's URL calls `allow_http_token_url`, a switch
/// that exists only in these tests.
fn credentials(endpoint: &TokenEndpoint) -> WorkloadIdentityCredentialsBuilder {
    WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url(endpoint.url())
        .allow_http_token_url()
        .environment_id(ENVIRONMENT_ID)
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .sleeper(|_| async {}.boxed())
}

/// The credentials read no environment variable. Tests set these four in a
/// child process to show that they change nothing.
const UNREAD_CLIENT_ID_ENV: &str = "WORKOS_CLIENT_ID";
const UNREAD_ENVIRONMENT_ID_ENV: &str = "WORKOS_ENVIRONMENT_ID";
const UNREAD_TOKEN_URL_ENV: &str = "WORKOS_WIF_TOKEN_URL";
const UNREAD_SCOPE_ENV: &str = "WORKOS_WIF_SCOPE";

fn client(api: &Api, credentials: &WorkloadIdentityCredentials) -> Client {
    Client::builder()
        .base_url(api.server.uri())
        .credentials(credentials.clone())
        .build()
}

/// One API request: `GET /organizations`.
async fn list(client: &Client) -> Result<(), Error> {
    client
        .organizations()
        .list_organizations(Default::default())
        .await
        .map(|_| ())
}

fn wif_error(result: Result<(), Error>) -> WorkloadIdentityError {
    match result {
        Err(Error::WorkloadIdentity(error)) => error,
        other => panic!("expected a WorkloadIdentityError, got {other:?}"),
    }
}

/// A clock the test moves by hand.
#[derive(Clone)]
struct TestClock {
    origin: Instant,
    elapsed: Arc<Mutex<Duration>>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            elapsed: Arc::default(),
        }
    }

    fn advance_to(&self, seconds: u64) {
        *self.elapsed.lock().unwrap() = Duration::from_secs(seconds);
    }

    fn reader(&self) -> impl Fn() -> Instant + Send + Sync + 'static {
        let clock = self.clone();
        move || clock.origin + *clock.elapsed.lock().unwrap()
    }
}

/// Makes a request at t=0, `fresh_at` and `stale_at`, and checks that only
/// the last one triggers a second exchange.
async fn assert_refreshes_between(endpoint: TokenEndpoint, fresh_at: u64, stale_at: u64) {
    let api = Api::start().await;
    let clock = TestClock::new();
    let credentials = credentials(&endpoint)
        .clock(clock.reader())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    list(&client).await.unwrap();
    clock.advance_to(fresh_at);
    list(&client).await.unwrap();
    assert_eq!(
        endpoint.count().await,
        1,
        "refreshed too early, at t={fresh_at}s"
    );

    clock.advance_to(stale_at);
    list(&client).await.unwrap();
    assert_eq!(
        endpoint.count().await,
        2,
        "did not refresh at t={stale_at}s"
    );
    assert_eq!(
        api.bearers().await,
        ["Bearer access-1", "Bearer access-1", "Bearer access-2"]
    );
}

// ---------------------------------------------------------------------------
// Exchange transports for the concurrency and connection-failure cases
// ---------------------------------------------------------------------------

/// Sends the exchange for real, then holds the response until released.
struct HeldTransport {
    inner: SharedTransport,
    gate: tokio::sync::Semaphore,
}

impl HeldTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: default_transport().unwrap(),
            gate: tokio::sync::Semaphore::new(0),
        })
    }

    fn release(&self) {
        self.gate.close();
    }
}

#[async_trait]
impl HttpTransport for HeldTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let response = self.inner.execute(request).await;
        // Resolves when the gate is closed.
        let _ = self.gate.acquire().await;
        response
    }
}

/// Fails the first call as a refused connection, then sends for real.
struct FailsToConnectOnce {
    inner: SharedTransport,
    calls: AtomicUsize,
}

#[async_trait]
impl HttpTransport for FailsToConnectOnce {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(TransportError::connect("connection refused"));
        }
        self.inner.execute(request).await
    }
}

/// Callers currently waiting on the shared exchange.
fn waiting(credentials: &WorkloadIdentityCredentials) -> usize {
    let state = credentials.inner.lock();
    state
        .inflight
        .as_ref()
        .and_then(|inflight| inflight.call.strong_count())
        // One handle is the state's own.
        .map_or(0, |handles| handles.saturating_sub(1))
}

async fn wait_until_waiting(credentials: &WorkloadIdentityCredentials, callers: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while waiting(credentials) != callers {
        assert!(
            Instant::now() < deadline,
            "never saw {callers} waiting callers"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

// ---------------------------------------------------------------------------
// Running a case in a child process with a controlled environment
// ---------------------------------------------------------------------------

/// `std::env::set_var` is unsafe in edition 2024 and this crate forbids
/// unsafe code, so the cases that depend on real environment variables run
/// themselves again in a child process whose environment is set up front.
const CHILD_MARKER: &str = "WORKOS_WIF_TEST_CHILD";
const TEST_MODULE: &str = "workload_identity::tests";
const WIF_VARIABLES: [&str; 4] = [
    UNREAD_CLIENT_ID_ENV,
    UNREAD_ENVIRONMENT_ID_ENV,
    UNREAD_TOKEN_URL_ENV,
    UNREAD_SCOPE_ENV,
];

fn is_child(test: &str) -> bool {
    std::env::var(CHILD_MARKER).as_deref() == Ok(test)
}

/// Run `test` alone in a child process with `set` added to its environment
/// and every WIF variable not in `set` removed. Fails if the child fails.
async fn run_in_child(test: &'static str, set: Vec<(&'static str, String)>) {
    let output = tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg(format!("{TEST_MODULE}::{test}"))
            .args(["--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_MARKER, test);
        for name in WIF_VARIABLES {
            command.env_remove(name);
        }
        for (name, value) in set {
            command.env(name, value);
        }
        command.output().unwrap()
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "the child run of {test} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// WIF-01 to WIF-08: exchange, cache and refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wif_01_first_request_sends_one_exchange_post() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let unscoped = credentials(&endpoint).build().unwrap();

    list(&client(&api, &unscoped)).await.unwrap();

    let requests = endpoint.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, Method::POST);
    assert_eq!(requests[0].url.path(), "/oauth2/token");
    assert_eq!(
        header(&requests[0], "content-type").as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(
        header(&requests[0], "accept").as_deref(),
        Some("application/json")
    );
    assert_eq!(header(&requests[0], "authorization"), None);

    let form = &endpoint.forms().await[0];
    let expected = HashMap::from([
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", "assertion-1"),
        ("client_id", "client_wif_test"),
        ("resource", "https://api.workos.com"),
    ]);
    assert_eq!(
        form.len(),
        expected.len(),
        "unexpected form fields: {form:?}"
    );
    for (field, value) in expected {
        assert_eq!(
            form.get(field).map(String::as_str),
            Some(value),
            "field {field}"
        );
    }
    assert!(!form.contains_key("scope"));
    assert!(!form.contains_key("client_secret"));

    // Again on a new instance, with a scope.
    let endpoint = TokenEndpoint::start().await;
    let scoped = credentials(&endpoint).scope("orgs:write").build().unwrap();
    list(&client(&api, &scoped)).await.unwrap();

    let forms = endpoint.forms().await;
    assert_eq!(forms.len(), 1);
    assert_eq!(
        forms[0].get("scope").map(String::as_str),
        Some("orgs:write")
    );
    assert!(!forms[0].contains_key("client_secret"));
}

#[tokio::test]
async fn wif_02_api_request_carries_access_token_and_environment_header() {
    const TEST: &str = "wif_02_api_request_carries_access_token_and_environment_header";
    if !is_child(TEST) {
        // Part (b) needs the variable in the real environment, so the whole
        // case runs again in a child process that has it set.
        return run_in_child(
            TEST,
            vec![(UNREAD_ENVIRONMENT_ID_ENV, "environment_env".to_owned())],
        )
        .await;
    }
    assert_eq!(
        std::env::var(UNREAD_ENVIRONMENT_ID_ENV).as_deref(),
        Ok("environment_env")
    );

    // (a) With an environment ID: the access token and the environment header.
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let credentials = credentials(&endpoint).build().unwrap();

    list(&client(&api, &credentials)).await.unwrap();

    let requests = api.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        header(&requests[0], "authorization").as_deref(),
        Some("Bearer access-1")
    );
    assert_eq!(
        header(&requests[0], "x-url-environment-id").as_deref(),
        Some("environment_wif_test")
    );

    // (b) A new instance with no environment ID, built while the environment
    // sets the variable the SDK does not read: building it is not an error,
    // and the header is not sent.
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let without_environment = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url(endpoint.url())
        .allow_http_token_url()
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .sleeper(|_| async {}.boxed())
        .build()
        .expect("credentials build without an environment ID");

    list(&client(&api, &without_environment)).await.unwrap();

    let requests = api.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        header(&requests[0], "authorization").as_deref(),
        Some("Bearer access-1")
    );
    assert_eq!(header(&requests[0], "x-url-environment-id"), None);
}

#[tokio::test]
async fn wif_03_second_request_reuses_the_cached_token() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let clock = TestClock::new();
    let credentials = credentials(&endpoint)
        .clock(clock.reader())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    list(&client).await.unwrap();
    list(&client).await.unwrap();

    assert_eq!(endpoint.count().await, 1);
    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-1"]);
}

#[tokio::test]
async fn wif_04_refreshes_when_less_than_60_seconds_remain() {
    assert_refreshes_between(TokenEndpoint::with(Vec::new(), Some(300)).await, 239, 241).await;
}

#[tokio::test]
async fn wif_05_refresh_threshold_is_20_percent_for_a_short_lifetime() {
    assert_refreshes_between(TokenEndpoint::with(Vec::new(), Some(100)).await, 79, 81).await;
}

#[tokio::test]
async fn wif_06_missing_expires_in_is_treated_as_300_seconds() {
    assert_refreshes_between(TokenEndpoint::with(Vec::new(), None).await, 239, 241).await;
}

#[tokio::test]
async fn wif_07_two_instances_never_share_a_token() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let first = credentials(&endpoint).build().unwrap();
    let second = credentials(&endpoint).build().unwrap();

    list(&client(&api, &first)).await.unwrap();
    list(&client(&api, &second)).await.unwrap();

    assert_eq!(endpoint.count().await, 2);
    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-2"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wif_08_concurrent_first_requests_share_one_exchange() {
    const CALLERS: usize = 20;
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let held = HeldTransport::new();
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let credentials = credentials(&endpoint)
        .identity_token_provider(provider("assertion-1", &provider_calls))
        .transport(held.clone())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    let requests: Vec<_> = (0..CALLERS)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move { list(&client).await })
        })
        .collect();

    // The endpoint's response is held until every caller is waiting on it.
    wait_until_waiting(&credentials, CALLERS).await;
    held.release();

    for request in requests {
        request.await.unwrap().unwrap();
    }
    assert_eq!(endpoint.count().await, 1);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.bearers().await, vec!["Bearer access-1"; CALLERS]);
}

// ---------------------------------------------------------------------------
// WIF-09 to WIF-13: 401 recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wif_09_a_401_exchanges_again_and_retries_once() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[401], 200).await;
    let credentials = credentials(&endpoint).build().unwrap();

    list(&client(&api, &credentials)).await.unwrap();

    assert_eq!(endpoint.count().await, 2);
    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-2"]);
}

#[tokio::test]
async fn wif_10_a_second_401_is_returned_to_the_caller() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[], 401).await;
    let credentials = credentials(&endpoint).build().unwrap();

    let error = list(&client(&api, &credentials)).await.unwrap_err();

    assert!(
        matches!(error, Error::Api(_)),
        "unexpected error: {error:?}"
    );
    assert!(error.is_unauthorized());
    assert_eq!(endpoint.count().await, 2);
    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-2"]);
}

#[tokio::test]
async fn wif_11_a_late_401_does_not_discard_a_newer_token() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let credentials = credentials(&endpoint).build().unwrap();

    let first = credentials.resolve().await.unwrap();
    assert_eq!(first.generation, 1);
    assert_eq!(first.headers[AUTHORIZATION], "Bearer access-1");
    assert!(first.recoverable);

    credentials.invalidate(first.generation);
    let second = credentials.resolve().await.unwrap();
    assert_eq!(second.generation, 2);
    assert_eq!(second.headers[AUTHORIZATION], "Bearer access-2");

    // The late 401 for generation 1.
    credentials.invalidate(first.generation);
    list(&client(&api, &credentials)).await.unwrap();

    assert_eq!(credentials.resolve().await.unwrap().generation, 2);
    assert_eq!(endpoint.count().await, 2);
    assert_eq!(api.bearers().await, ["Bearer access-2"]);
}

#[tokio::test]
async fn wif_12_transport_retries_do_not_reset_the_recovery_allowance() {
    let endpoint = TokenEndpoint::start().await;
    // 401, then 503, then 401; a fourth attempt would get a 200.
    let api = Api::scripted(&[401, 503, 401], 200).await;
    let credentials = credentials(&endpoint).build().unwrap();

    let error = list(&client(&api, &credentials)).await.unwrap_err();

    assert!(error.is_unauthorized(), "unexpected error: {error:?}");
    assert_eq!(endpoint.count().await, 2);
    assert_eq!(
        api.bearers().await,
        ["Bearer access-1", "Bearer access-2", "Bearer access-2"]
    );
}

/// `request_with_body_opts` takes query parameters; this is "none".
#[derive(serde::Serialize)]
struct NoQuery {}

#[tokio::test]
async fn wif_13_the_401_retry_resends_the_same_body_and_idempotency_key() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[401], 200).await;
    let credentials = credentials(&endpoint).build().unwrap();
    // The Rust SDK generates no idempotency key, so the case passes one.
    let options = RequestOptions::new().idempotency_key("idempotency-key-1");

    let _: serde_json::Value = client(&api, &credentials)
        .request_with_body_opts(
            Method::POST,
            "/organizations",
            &NoQuery {},
            Some(&json!({ "name": "Acme", "domains": ["acme.test"] })),
            Some(&options),
        )
        .await
        .unwrap();

    let requests = api.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, Method::POST);
    assert!(!requests[0].body.is_empty());
    assert_eq!(requests[0].body, requests[1].body);
    assert_eq!(
        header(&requests[0], "idempotency-key").as_deref(),
        Some("idempotency-key-1")
    );
    assert_eq!(
        header(&requests[0], "idempotency-key"),
        header(&requests[1], "idempotency-key")
    );
    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-2"]);
}

#[tokio::test]
async fn recovery_applies_to_a_post_that_is_not_retry_eligible() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[401], 200).await;
    let credentials = credentials(&endpoint).build().unwrap();

    // No idempotency key: the retry budget for this POST is one attempt, and
    // the 401 recovery is still made on top of it.
    let _: serde_json::Value = client(&api, &credentials)
        .request_json(Method::POST, "/organizations", &json!({ "name": "Acme" }))
        .await
        .unwrap();

    assert_eq!(api.bearers().await, ["Bearer access-1", "Bearer access-2"]);
}

#[tokio::test]
async fn a_per_request_authorization_header_bypasses_the_credentials() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[], 401).await;
    let credentials = credentials(&endpoint).build().unwrap();
    let options = RequestOptions::new().header(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer end-user-token"),
    );

    let error = client(&api, &credentials)
        .organizations()
        .list_organizations_with_options(Default::default(), Some(&options))
        .await
        .unwrap_err();

    // Sent as built, with no exchange, no environment header and no recovery.
    assert!(error.is_unauthorized());
    assert_eq!(endpoint.count().await, 0);
    let requests = api.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        header(&requests[0], "authorization").as_deref(),
        Some("Bearer end-user-token")
    );
    assert_eq!(header(&requests[0], ENVIRONMENT_ID_HEADER), None);
}

// ---------------------------------------------------------------------------
// WIF-14 to WIF-18: exchange failures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wif_14_exchange_retries_on_connection_failure_429_and_5xx() {
    let api = Api::start().await;

    // (a) 503, then 429 with `Retry-After: 0`, then 200.
    let endpoint = TokenEndpoint::scripted(vec![
        status(503),
        Reply::Raw(ResponseTemplate::new(429).insert_header("retry-after", "0")),
    ])
    .await;
    let calls = Arc::new(AtomicUsize::new(0));
    let credentials_a = credentials(&endpoint)
        .identity_token_provider(provider("assertion-1", &calls))
        .build()
        .unwrap();
    list(&client(&api, &credentials_a)).await.unwrap();
    assert_eq!(endpoint.count().await, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // (b) The first attempt fails to connect and the second returns 200.
    let endpoint = TokenEndpoint::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let credentials_b = credentials(&endpoint)
        .identity_token_provider(provider("assertion-1", &calls))
        .transport(Arc::new(FailsToConnectOnce {
            inner: default_transport().unwrap(),
            calls: AtomicUsize::new(0),
        }))
        .build()
        .unwrap();
    list(&client(&api, &credentials_b)).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(endpoint.count().await, 1);

    // (c) The provider fails once, then returns `assertion-2`.
    let endpoint = TokenEndpoint::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let flaky = {
        let calls = calls.clone();
        move |_: String| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if call == 0 {
                    Err("the platform was not ready")
                } else {
                    Ok("assertion-2".to_owned())
                }
            }
        }
    };
    let credentials_c = credentials(&endpoint)
        .identity_token_provider(flaky)
        .build()
        .unwrap();
    list(&client(&api, &credentials_c)).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let forms = endpoint.forms().await;
    assert_eq!(forms.len(), 1);
    assert_eq!(
        forms[0].get("assertion").map(String::as_str),
        Some("assertion-2")
    );

    // Fourth run: 429 with `Retry-After: 1`, then 200, with a sleeper that
    // records what it was asked to wait.
    let endpoint = TokenEndpoint::scripted(vec![Reply::Raw(
        ResponseTemplate::new(429).insert_header("retry-after", "1"),
    )])
    .await;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let recorded = waits.clone();
    let credentials_d = credentials(&endpoint)
        .sleeper(move |delay| {
            recorded.lock().unwrap().push(delay);
            async {}.boxed()
        })
        .build()
        .unwrap();
    list(&client(&api, &credentials_d)).await.unwrap();
    assert_eq!(endpoint.count().await, 2);
    let waits = waits.lock().unwrap();
    assert_eq!(waits.len(), 1);
    assert!(
        waits[0] >= Duration::from_secs(1),
        "waited only {:?}",
        waits[0]
    );
}

#[tokio::test]
async fn a_refused_connection_is_retried_until_the_budget_runs_out() {
    // Nothing listens on this port once the listener is dropped.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let credentials = credentials(&endpoint)
        .token_url(format!("http://127.0.0.1:{port}/oauth2/token"))
        .identity_token_provider(provider("assertion-1", &calls))
        .build()
        .unwrap();

    let error = wif_error(list(&client(&api, &credentials)).await);

    assert_eq!(error.code, "exchange_failed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "one attempt plus the SDK's three retries"
    );
    assert!(api.requests().await.is_empty());
}

#[tokio::test]
async fn wif_15_oauth_errors_are_typed_and_not_retried() {
    let api = Api::start().await;
    for code in [
        "invalid_grant",
        "invalid_target",
        "invalid_client",
        "unauthorized_client",
        "invalid_scope",
        "invalid_request",
    ] {
        let endpoint = TokenEndpoint::scripted(vec![oauth_error(code)]).await;
        let credentials = credentials(&endpoint).build().unwrap();

        let error = wif_error(list(&client(&api, &credentials)).await);

        assert_eq!(error.code, code);
        assert_eq!(error.description, format!("description for {code}"));
        assert!(!error.hint.is_empty());
        assert_ne!(
            error.hint,
            error::DEFAULT_HINT,
            "{code} should have its own hint"
        );
        assert_eq!(
            error.to_string(),
            format!("{code}: {} description for {code}", error.hint)
        );
        assert_eq!(endpoint.count().await, 1, "{code} must not be retried");
    }
    assert!(api.requests().await.is_empty());
}

#[tokio::test]
async fn wif_16_a_failed_exchange_is_not_cached() {
    let endpoint = TokenEndpoint::scripted(vec![oauth_error("invalid_grant")]).await;
    let api = Api::start().await;
    let credentials = credentials(&endpoint).build().unwrap();
    let client = client(&api, &credentials);

    let error = wif_error(list(&client).await);
    assert_eq!(error.code, "invalid_grant");

    list(&client).await.unwrap();
    assert_eq!(endpoint.count().await, 2);
    assert_eq!(api.bearers().await, ["Bearer access-1"]);
    assert_eq!(waiting(&credentials), 0);
}

/// `Display` and `Debug` of the error and of every error in its source chain.
fn every_rendering(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = String::new();
    let mut current = Some(error);
    while let Some(error) = current {
        text.push_str(&format!("{error}\n{error:?}\n"));
        current = error.source();
    }
    text
}

#[tokio::test]
async fn wif_17_tokens_never_appear_in_errors() {
    const ASSERTION: &str = "SECRET-ASSERTION-VALUE";
    const ACCESS_TOKEN: &str = "SECRET-ACCESS-VALUE";
    let secret_success = || {
        Reply::Raw(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 300,
        })))
    };
    let secret_provider = |_: String| async { Ok::<_, ProviderError>(ASSERTION.to_owned()) };
    let mut rendered = String::new();

    // An `invalid_grant` exchange.
    let endpoint = TokenEndpoint::scripted(vec![oauth_error("invalid_grant")]).await;
    let api = Api::start().await;
    let credentials_a = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_a)).await.unwrap_err();
    assert_eq!(error.workload_identity().unwrap().code, "invalid_grant");
    rendered.push_str(&every_rendering(&error));

    // A 500 from the token endpoint until the retries run out.
    let endpoint = TokenEndpoint::scripted((0..10).map(|_| status(500)).collect()).await;
    let credentials_b = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_b)).await.unwrap_err();
    assert_eq!(error.workload_identity().unwrap().code, "exchange_failed");
    assert_eq!(endpoint.count().await, 4);
    rendered.push_str(&every_rendering(&error));

    // A provider that raises.
    let endpoint = TokenEndpoint::start().await;
    let credentials_c = credentials(&endpoint)
        .identity_token_provider(|_: String| async { Err::<String, _>("the platform refused") })
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_c)).await.unwrap_err();
    assert_eq!(error.workload_identity().unwrap().code, "provider_failed");
    assert_eq!(endpoint.count().await, 0);
    rendered.push_str(&every_rendering(&error));

    // A second 401 from the API, with a real access token in play.
    let endpoint = TokenEndpoint::scripted(vec![secret_success(), secret_success()]).await;
    let api = Api::scripted(&[], 401).await;
    let credentials_d = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_d)).await.unwrap_err();
    assert!(error.is_unauthorized());
    assert_eq!(
        api.bearers().await,
        vec![format!("Bearer {ACCESS_TOKEN}"); 2]
    );
    rendered.push_str(&every_rendering(&error));

    // The credentials and a snapshot holding the live token.
    let endpoint = TokenEndpoint::scripted(vec![secret_success()]).await;
    let credentials_e = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let snapshot = credentials_e.resolve().await.unwrap();
    assert_eq!(
        snapshot.headers[AUTHORIZATION],
        format!("Bearer {ACCESS_TOKEN}").as_str()
    );
    rendered.push_str(&format!(
        "{snapshot:?}\n{credentials_e:?}\n{:?}\n",
        snapshot.headers
    ));

    // The token endpoint repeats the assertion in a 400.
    let repeats_assertion = |status: u16| {
        Reply::Raw(ResponseTemplate::new(status).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": format!("JWT {ASSERTION} failed validation"),
        })))
    };
    let endpoint = TokenEndpoint::scripted(vec![repeats_assertion(400)]).await;
    let api = Api::start().await;
    let credentials_f = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_f)).await.unwrap_err();
    let exchange_error = error.workload_identity().unwrap();
    assert_eq!(exchange_error.code, "invalid_grant");
    assert_eq!(
        exchange_error.description,
        "JWT [redacted] failed validation"
    );
    assert_eq!(endpoint.count().await, 1);
    rendered.push_str(&every_rendering(&error));

    // The same body with a 503 until the retries run out. The last failure
    // keeps the server's text, so that text is cleaned as well.
    let endpoint = TokenEndpoint::scripted((0..10).map(|_| repeats_assertion(503)).collect()).await;
    let credentials_g = credentials(&endpoint)
        .identity_token_provider(secret_provider)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_g)).await.unwrap_err();
    let exchange_error = error.workload_identity().unwrap();
    assert_eq!(exchange_error.code, "invalid_grant");
    assert_eq!(
        exchange_error.description,
        "JWT [redacted] failed validation"
    );
    assert_eq!(endpoint.count().await, 4);
    rendered.push_str(&every_rendering(&error));

    assert!(!rendered.is_empty());
    assert!(
        !rendered.contains(ASSERTION),
        "the assertion leaked:\n{rendered}"
    );
    assert!(
        !rendered.contains(ACCESS_TOKEN),
        "the access token leaked:\n{rendered}"
    );
}

#[tokio::test]
async fn the_assertion_is_taken_out_of_the_server_text_before_it_is_cut() {
    const ASSERTION: &str = "SECRET-ASSERTION-VALUE";
    let api = Api::start().await;
    let error_for = async |body: serde_json::Value| {
        let endpoint = TokenEndpoint::scripted(vec![Reply::Raw(
            ResponseTemplate::new(400).set_body_json(body),
        )])
        .await;
        let credentials = credentials(&endpoint)
            .identity_token_provider(|_: String| async {
                Ok::<_, ProviderError>(ASSERTION.to_owned())
            })
            .build()
            .unwrap();
        list(&client(&api, &credentials)).await.unwrap_err()
    };

    // The assertion starts at character 496. Cut first, and its first five
    // characters would stay; replaced first, the cut goes through the marker.
    let error = error_for(json!({
        "error": "invalid_grant",
        "error_description": format!("{}{ASSERTION} failed validation", "x".repeat(495)),
    }))
    .await;
    let description = &error.workload_identity().unwrap().description;
    assert_eq!(description, &format!("{}[reda", "x".repeat(495)));
    assert!(!every_rendering(&error).contains("SECRE"));

    // Every occurrence goes, in `error` as well as in `error_description`.
    // The hint is the one for the code the server sent.
    let error = error_for(json!({
        "error": ASSERTION,
        "error_description": format!("{ASSERTION} is not {ASSERTION}"),
    }))
    .await;
    let exchange_error = error.workload_identity().unwrap();
    assert_eq!(exchange_error.code, "[redacted]");
    assert_eq!(exchange_error.description, "[redacted] is not [redacted]");
    assert_eq!(exchange_error.hint, error::DEFAULT_HINT);
    assert!(!every_rendering(&error).contains(ASSERTION));

    // Nothing is replaced when there is no assertion to look for.
    let unchanged = WorkloadIdentityError::from_token_endpoint("invalid_grant", "abc", "");
    assert_eq!(unchanged.code, "invalid_grant");
    assert_eq!(unchanged.description, "abc");
}

/// Answers every exchange with a 503 and an OAuth error that repeats the
/// assertion it was sent.
struct RepeatsTheAssertion;

impl Respond for RepeatsTheAssertion {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let assertion = url::form_urlencoded::parse(&request.body)
            .find(|(name, _)| name == "assertion")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        ResponseTemplate::new(503).set_body_json(json!({
            "error": "temporarily_unavailable",
            "error_description": format!("cannot validate {assertion} now"),
        }))
    }
}

#[tokio::test]
async fn each_attempt_takes_out_the_assertion_it_sent() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(RepeatsTheAssertion)
        .mount(&server)
        .await;
    let endpoint = TokenEndpoint { server };
    let api = Api::start().await;
    // A new assertion on every call, as a platform provider returns.
    let calls = Arc::new(AtomicUsize::new(0));
    let new_assertion_each_time = {
        let calls = calls.clone();
        move |_: String| {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move { Ok::<_, ProviderError>(format!("SECRET-ASSERTION-{n}")) }
        }
    };
    let credentials = credentials(&endpoint)
        .identity_token_provider(new_assertion_each_time)
        .build()
        .unwrap();

    let error = list(&client(&api, &credentials)).await.unwrap_err();

    // Four attempts, four assertions. The error is the last attempt's, with
    // the fourth assertion taken out.
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(endpoint.count().await, 4);
    let exchange_error = error.workload_identity().unwrap();
    assert_eq!(exchange_error.code, "temporarily_unavailable");
    assert_eq!(exchange_error.description, "cannot validate [redacted] now");
    assert!(!every_rendering(&error).contains("SECRET-ASSERTION"));
}

#[tokio::test]
async fn the_identity_token_is_trimmed_once_before_it_is_sent() {
    const ASSERTION: &str = "SECRET-ASSERTION-VALUE";
    let api = Api::start().await;
    // A callback that keeps the line break of the file or the response body
    // it read the token from.
    let padded = |_: String| async { Ok::<_, ProviderError>(format!(" \t{ASSERTION}\r\n")) };

    // The form carries the token and nothing around it.
    let endpoint = TokenEndpoint::start().await;
    let credentials_a = credentials(&endpoint)
        .identity_token_provider(padded)
        .build()
        .unwrap();
    list(&client(&api, &credentials_a)).await.unwrap();
    let forms = endpoint.forms().await;
    assert_eq!(
        forms[0].get("assertion").map(String::as_str),
        Some(ASSERTION)
    );
    let body = String::from_utf8(endpoint.requests().await[0].body.clone()).unwrap();
    assert!(body.contains(&format!("assertion={ASSERTION}&")), "{body}");

    // The endpoint repeats the token without the whitespace. The redaction
    // looks for the string the form carried, so it finds the token.
    let endpoint = TokenEndpoint::scripted(vec![Reply::Raw(
        ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": format!("JWT {ASSERTION} failed validation"),
        })),
    )])
    .await;
    let credentials_b = credentials(&endpoint)
        .identity_token_provider(padded)
        .build()
        .unwrap();
    let error = list(&client(&api, &credentials_b)).await.unwrap_err();
    assert_eq!(
        error.workload_identity().unwrap().description,
        "JWT [redacted] failed validation"
    );
    assert!(!every_rendering(&error).contains(ASSERTION));

    // Whitespace alone is still an empty token: nothing is sent.
    let endpoint = TokenEndpoint::start().await;
    let credentials_c = credentials(&endpoint)
        .identity_token_provider(|_: String| async { Ok::<_, ProviderError>(" \r\n".to_owned()) })
        .build()
        .unwrap();
    let error = wif_error(list(&client(&api, &credentials_c)).await);
    assert_eq!(error.code, "provider_failed");
    assert_eq!(endpoint.count().await, 0);
}

#[tokio::test]
async fn token_env_trims_the_whitespace_around_the_token() {
    const TEST: &str = "token_env_trims_the_whitespace_around_the_token";
    const PADDED: &str = "WORKOS_WIF_TEST_PADDED_JWT";
    const BLANK: &str = "WORKOS_WIF_TEST_BLANK_JWT";

    if !is_child(TEST) {
        run_in_child(
            TEST,
            vec![
                (PADDED, " \tassertion-env\r\n".to_owned()),
                (BLANK, " \r\n".to_owned()),
            ],
        )
        .await;
        return;
    }

    assert_eq!(std::env::var(PADDED).as_deref(), Ok(" \tassertion-env\r\n"));
    assert_eq!(
        token_env(PADDED).token(AUDIENCE).await.unwrap(),
        "assertion-env"
    );
    // A variable that holds only whitespace is empty. The error names the
    // variable.
    let error = token_env(BLANK).token(AUDIENCE).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("the environment variable {BLANK} is unset or empty")
    );
}

// ---------------------------------------------------------------------------
// The attempt limit and the exchange deadline
// ---------------------------------------------------------------------------

/// One step of a [`ScriptedTransport`].
enum Step {
    /// Never answers.
    Stall,
    /// Answers with this status, `Retry-After` value and JSON body.
    Answer(u16, Option<&'static str>, serde_json::Value),
}

fn token_response() -> Step {
    Step::Answer(
        200,
        None,
        json!({ "access_token": "access-1", "token_type": "Bearer", "expires_in": 300 }),
    )
}

fn unavailable(retry_after: Option<&'static str>) -> Step {
    Step::Answer(
        503,
        retry_after,
        json!({
            "error": "temporarily_unavailable",
            "error_description": "Retry with a new assertion.",
        }),
    )
}

/// A transport that sends nothing. It plays `script`, then stalls. With no
/// network in the test, a paused Tokio clock moves only when the exchange
/// waits on a timer. It keeps each request it was given.
struct ScriptedTransport {
    script: Mutex<VecDeque<Step>>,
    calls: AtomicUsize,
    requests: Mutex<Vec<HttpRequest>>,
}

impl ScriptedTransport {
    fn new(script: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.into()),
            calls: AtomicUsize::new(0),
            requests: Mutex::default(),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// The URL of each request, in order.
    fn urls(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests.iter().map(|request| request.url.clone()).collect()
    }

    /// The `assertion` form field of each request, in order.
    fn assertions(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .map(|request| {
                let body = request.body.as_deref().unwrap_or_default();
                url::form_urlencoded::parse(body)
                    .find(|(name, _)| name == "assertion")
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            })
            .collect()
    }
}

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(request);
        let step = self.script.lock().unwrap().pop_front();
        match step {
            Some(Step::Answer(status, retry_after, body)) => {
                let mut headers = HeaderMap::new();
                if let Some(seconds) = retry_after {
                    headers.insert("retry-after", HeaderValue::from_static(seconds));
                }
                Ok(HttpResponse {
                    status: http::StatusCode::from_u16(status).unwrap(),
                    headers,
                    body: body.to_string().into(),
                })
            }
            Some(Step::Stall) | None => std::future::pending().await,
        }
    }
}

/// Credentials that exchange through `transport`, with the real wait between
/// attempts. Use with a paused clock.
fn scripted_credentials(transport: &Arc<ScriptedTransport>) -> WorkloadIdentityCredentials {
    WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url("https://auth.example.test/oauth2/token")
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .transport(transport.clone())
        .build()
        .unwrap()
}

fn resolve_error(result: Result<CredentialSnapshot, Error>) -> WorkloadIdentityError {
    match result {
        Err(Error::WorkloadIdentity(error)) => error,
        other => panic!("expected a WorkloadIdentityError, got {other:?}"),
    }
}

#[test]
fn one_attempt_has_a_third_of_the_exchange_deadline() {
    // Three attempts that stall fit in the deadline. With an attempt limit
    // equal to the deadline, the first one that stalls uses all of it.
    assert_eq!(exchange::ATTEMPT_TIMEOUT, Duration::from_secs(10));
    assert_eq!(EXCHANGE_DEADLINE, Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn an_attempt_that_stalls_is_given_up_after_10_seconds_and_retried() {
    let transport = ScriptedTransport::new(vec![Step::Stall, token_response()]);
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();

    let snapshot = credentials.resolve().await.unwrap();

    assert_eq!(snapshot.headers[AUTHORIZATION], "Bearer access-1");
    assert_eq!(transport.calls(), 2);
    // Ten seconds for the attempt that stalled, then the first backoff,
    // which is 200 milliseconds at most.
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
    assert!(elapsed <= Duration::from_millis(10_200), "{elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_that_never_answers_gets_three_attempts_inside_the_deadline() {
    let transport = ScriptedTransport::new(Vec::new());
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();

    let error = resolve_error(credentials.resolve().await);

    assert_eq!(error.code, "exchange_failed");
    // Two attempts of 10 seconds, and a third that gets the time that is
    // left. No fourth attempt starts at the deadline.
    assert_eq!(transport.calls(), 3);
    assert_eq!(started.elapsed(), EXCHANGE_DEADLINE);
    assert_eq!(waiting(&credentials), 0);
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_longer_than_the_deadline_returns_the_server_error_at_once() {
    let transport = ScriptedTransport::new(vec![unavailable(Some("120")), token_response()]);
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();

    let error = resolve_error(credentials.resolve().await);

    // The server's code, not "did not finish within 30 seconds".
    assert_eq!(error.code, "temporarily_unavailable");
    assert_eq!(error.description, "Retry with a new assertion.");
    assert!(!every_rendering(&error).contains("did not finish"));
    // No wait and no second attempt.
    assert_eq!(transport.calls(), 1);
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_is_waited_only_when_it_ends_before_the_deadline() {
    // One second less than the deadline: the wait is made and the second
    // attempt runs.
    let transport = ScriptedTransport::new(vec![unavailable(Some("29")), token_response()]);
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();
    let snapshot = credentials.resolve().await.unwrap();
    assert_eq!(snapshot.headers[AUTHORIZATION], "Bearer access-1");
    assert_eq!(transport.calls(), 2);
    assert_eq!(started.elapsed(), Duration::from_secs(29));

    // Equal to the deadline: the wait leaves no time for an attempt.
    let transport = ScriptedTransport::new(vec![unavailable(Some("30")), token_response()]);
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();
    let error = resolve_error(credentials.resolve().await);
    assert_eq!(error.code, "temporarily_unavailable");
    assert_eq!(transport.calls(), 1);
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn the_deadline_counts_the_time_the_earlier_attempts_used() {
    // The first attempt stalls for 10 seconds. A `Retry-After` of 20 seconds
    // then ends after the deadline, although it is shorter than 30 seconds.
    let transport =
        ScriptedTransport::new(vec![Step::Stall, unavailable(Some("20")), token_response()]);
    let credentials = scripted_credentials(&transport);
    let started = tokio::time::Instant::now();

    let error = resolve_error(credentials.resolve().await);

    assert_eq!(error.code, "temporarily_unavailable");
    assert_eq!(transport.calls(), 2);
    assert!(started.elapsed() < Duration::from_secs(11));
}

#[tokio::test]
async fn wif_18_the_exchange_does_not_follow_redirects() {
    let elsewhere = TokenEndpoint::start().await;
    let endpoint = TokenEndpoint::scripted(vec![Reply::Raw(
        ResponseTemplate::new(307).insert_header("location", elsewhere.url().as_str()),
    )])
    .await;
    let api = Api::start().await;
    let credentials = credentials(&endpoint).build().unwrap();

    let error = wif_error(list(&client(&api, &credentials)).await);

    assert_eq!(error.code, "exchange_failed");
    assert_eq!(elsewhere.count().await, 0);
    let requests = endpoint.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, Method::POST);
}

// ---------------------------------------------------------------------------
// WIF-19 to WIF-24: precedence, providers, cancellation, static keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wif_19_api_key_with_credentials_is_a_configuration_error() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let credentials = credentials(&endpoint).build().unwrap();

    let result = Client::builder()
        .api_key("sk_test_explicit")
        .credentials(credentials)
        .base_url(api.server.uri())
        .try_build();

    match result {
        Err(Error::Builder(message)) => {
            assert!(
                message.contains("api_key") && message.contains("credentials"),
                "{message}"
            );
        }
        Err(other) => panic!("expected a configuration error, got {other:?}"),
        Ok(_) => panic!("expected a configuration error, got a client"),
    }
    assert_eq!(endpoint.count().await, 0);
    assert!(api.requests().await.is_empty());
}

#[tokio::test]
async fn wif_20_credentials_win_over_the_environment_api_key() {
    const TEST: &str = "wif_20_credentials_win_over_the_environment_api_key";
    const ENV_KEY: &str = "sk_test_env";
    if !is_child(TEST) {
        return run_in_child(TEST, vec![("WORKOS_API_KEY", ENV_KEY.to_owned())]).await;
    }
    assert_eq!(std::env::var("WORKOS_API_KEY").as_deref(), Ok(ENV_KEY));
    let sent_env_key = |requests: &[Request]| {
        requests
            .iter()
            .any(|request| format!("{:?}", request.headers).contains(ENV_KEY))
    };

    // (a) Valid credentials: the API sees the access token, never the key.
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let valid = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url(endpoint.url())
        .allow_http_token_url()
        .environment_id(ENVIRONMENT_ID)
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .build()
        .unwrap();
    list(&client(&api, &valid)).await.unwrap();
    assert_eq!(api.bearers().await, ["Bearer access-1"]);
    assert!(!sent_env_key(&api.requests().await));
    assert!(!sent_env_key(&endpoint.requests().await));

    // (b) A token URL that is not https: construction fails. No token URL is
    // not an error now, because the credentials use the default one.
    let error = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url("http://auth.example.test/oauth2/token")
        .environment_id(ENVIRONMENT_ID)
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .build()
        .unwrap_err();
    assert_eq!(error.code, "invalid_configuration");
    assert_eq!(error.description, "token_url must be an absolute https URL");

    // (c) A failing exchange is an error, not a fallback to the key.
    let endpoint = TokenEndpoint::scripted(vec![oauth_error("invalid_client")]).await;
    let api = Api::start().await;
    let failing = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url(endpoint.url())
        .allow_http_token_url()
        .environment_id(ENVIRONMENT_ID)
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .build()
        .unwrap();
    let error = wif_error(list(&client(&api, &failing)).await);
    assert_eq!(error.code, "invalid_client");
    assert!(api.requests().await.is_empty());
    assert!(!sent_env_key(&endpoint.requests().await));
}

#[tokio::test]
async fn wif_21_token_file_is_read_again_on_every_exchange() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let clock = TestClock::new();
    let path = std::env::temp_dir().join(format!("workos-wif-21-{}.jwt", std::process::id()));
    std::fs::write(&path, "assertion-1\n").unwrap();
    let credentials = credentials(&endpoint)
        .identity_token_provider(token_file(&path))
        .clock(clock.reader())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    list(&client).await.unwrap();
    std::fs::write(&path, "  assertion-2\n\n").unwrap();
    clock.advance_to(300);
    list(&client).await.unwrap();
    std::fs::remove_file(&path).unwrap();

    let forms = endpoint.forms().await;
    assert_eq!(forms.len(), 2);
    assert_eq!(
        forms[0].get("assertion").map(String::as_str),
        Some("assertion-1")
    );
    assert_eq!(
        forms[1].get("assertion").map(String::as_str),
        Some("assertion-2")
    );

    // A missing file is a provider failure, and names the file, not a token.
    clock.advance_to(600);
    let error = wif_error(list(&client).await);
    assert_eq!(error.code, "provider_failed");
}

#[tokio::test]
async fn wif_22_env_and_callback_providers_and_no_environment_defaults() {
    const TEST: &str = "wif_22_env_and_callback_providers_and_no_environment_defaults";
    const TOKEN_URL: &str = "WORKOS_WIF_TEST_TOKEN_URL";
    const API_URL: &str = "WORKOS_WIF_TEST_API_URL";

    if !is_child(TEST) {
        // The parent owns the mocks, because their URLs have to be in the
        // child's environment before it starts. The child makes the requests.
        let endpoint = TokenEndpoint::start().await;
        let api = Api::start().await;
        run_in_child(
            TEST,
            vec![
                ("MY_JWT", "assertion-env".to_owned()),
                // The SDK reads none of these three.
                (UNREAD_CLIENT_ID_ENV, "client_env".to_owned()),
                (
                    UNREAD_TOKEN_URL_ENV,
                    "https://ignored.example.test/oauth2/token".to_owned(),
                ),
                (UNREAD_SCOPE_ENV, "scope_env".to_owned()),
                (TOKEN_URL, endpoint.url()),
                (API_URL, api.server.uri()),
            ],
        )
        .await;

        // (d) fails at construction and (e) is only built, so they send
        // nothing.
        let forms = endpoint.forms().await;
        let field = |run: usize, name: &str| forms[run].get(name).cloned();
        assert_eq!(forms.len(), 3);
        // (a) token_env
        assert_eq!(field(0, "assertion").as_deref(), Some("assertion-env"));
        // (b) callback
        assert_eq!(field(1, "assertion").as_deref(), Some("assertion-cb"));
        // (c) None of the three variables is read: the client ID is the one
        // passed in code, there is no scope, and the POST reached this mock,
        // not the URL the variable names.
        assert_eq!(field(2, "client_id").as_deref(), Some("client_explicit"));
        assert_eq!(field(2, "scope"), None);
        return;
    }

    assert_eq!(
        std::env::var(UNREAD_CLIENT_ID_ENV).as_deref(),
        Ok("client_env")
    );
    assert_eq!(
        std::env::var(UNREAD_TOKEN_URL_ENV).as_deref(),
        Ok("https://ignored.example.test/oauth2/token")
    );
    assert_eq!(std::env::var(UNREAD_SCOPE_ENV).as_deref(), Ok("scope_env"));

    let callback = |_: String| async { Ok::<_, ProviderError>("assertion-cb".to_owned()) };
    let client = |credentials: WorkloadIdentityCredentials| {
        Client::builder()
            .base_url(std::env::var(API_URL).unwrap())
            .credentials(credentials)
            .build()
    };
    let explicit = || {
        WorkloadIdentityCredentials::builder()
            .client_id(CLIENT_ID)
            .token_url(std::env::var(TOKEN_URL).unwrap())
            .allow_http_token_url()
            .environment_id(ENVIRONMENT_ID)
    };

    // (a)
    let from_env = explicit()
        .identity_token_provider(token_env("MY_JWT"))
        .build()
        .unwrap();
    list(&client(from_env)).await.unwrap();
    // (b)
    let from_callback = explicit()
        .identity_token_provider(callback)
        .build()
        .unwrap();
    list(&client(from_callback)).await.unwrap();
    // (c) A provider, the mock's token URL and a client ID, and nothing else.
    let in_code = WorkloadIdentityCredentials::builder()
        .client_id("client_explicit")
        .token_url(std::env::var(TOKEN_URL).unwrap())
        .allow_http_token_url()
        .identity_token_provider(callback)
        .build()
        .unwrap();
    list(&client(in_code)).await.unwrap();
    // (d) No client ID passed: construction fails, although the variable the
    // SDK does not read is set.
    let error = WorkloadIdentityCredentials::builder()
        .token_url(std::env::var(TOKEN_URL).unwrap())
        .identity_token_provider(callback)
        .build()
        .unwrap_err();
    assert_eq!(error.code, "invalid_configuration");
    assert_eq!(error.description, "client_id is required");
    // (e) No token URL passed: the credentials use the default one, not the
    // URL in the variable the SDK does not read.
    let defaulted = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .identity_token_provider(callback)
        .build()
        .unwrap();
    assert_eq!(defaulted.inner.exchange.token_url, DEFAULT_TOKEN_URL);

    // An unset variable is a provider failure.
    let unset = explicit()
        .identity_token_provider(token_env("WORKOS_WIF_TEST_UNSET"))
        .sleeper(|_| async {}.boxed())
        .build()
        .unwrap();
    assert_eq!(
        wif_error(list(&client(unset)).await).code,
        "provider_failed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wif_23_cancelling_one_caller_does_not_cancel_the_exchange() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let held = HeldTransport::new();
    let credentials = credentials(&endpoint)
        .transport(held.clone())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    let caller_a = tokio::spawn({
        let client = client.clone();
        async move { list(&client).await }
    });
    let caller_b = tokio::spawn({
        let client = client.clone();
        async move { list(&client).await }
    });
    wait_until_waiting(&credentials, 2).await;

    // A gives up while the endpoint is still holding its response.
    caller_a.abort();
    assert!(caller_a.await.unwrap_err().is_cancelled());
    wait_until_waiting(&credentials, 1).await;
    held.release();

    caller_b.await.unwrap().unwrap();
    assert_eq!(endpoint.count().await, 1);
    assert_eq!(api.bearers().await, ["Bearer access-1"]);
}

#[tokio::test]
async fn the_exchange_finishes_even_when_every_caller_gives_up() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let held = HeldTransport::new();
    let credentials = credentials(&endpoint)
        .transport(held.clone())
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    let only_caller = tokio::spawn({
        let client = client.clone();
        async move { list(&client).await }
    });
    wait_until_waiting(&credentials, 1).await;
    only_caller.abort();
    assert!(only_caller.await.unwrap_err().is_cancelled());
    held.release();

    // The detached exchange stores its token; the next request reuses it.
    list(&client).await.unwrap();
    assert_eq!(endpoint.count().await, 1);
    assert_eq!(api.bearers().await, ["Bearer access-1"]);
}

#[tokio::test]
async fn wif_24_static_api_key_clients_are_unchanged() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::scripted(&[200], 401).await;
    let client = Client::builder()
        .api_key("sk_test_static")
        .base_url(api.server.uri())
        .build();
    assert_eq!(
        client.default_headers()[AUTHORIZATION],
        "Bearer sk_test_static"
    );
    assert_eq!(client.api_key(), "sk_test_static");

    list(&client).await.unwrap();
    let error = list(&client).await.unwrap_err();

    assert!(error.is_unauthorized());
    let requests = api.requests().await;
    assert_eq!(
        requests.len(),
        2,
        "the 401 is returned after exactly one attempt"
    );
    for request in &requests {
        assert_eq!(
            header(request, "authorization").as_deref(),
            Some("Bearer sk_test_static")
        );
        assert_eq!(header(request, ENVIRONMENT_ID_HEADER), None);
        assert_eq!(
            header(request, "user-agent").as_deref(),
            Some(concat!("workos-rust/", env!("CARGO_PKG_VERSION")))
        );
    }
    assert_eq!(endpoint.count().await, 0);

    // A client with no key at all still sends no `Authorization` header.
    let api = Api::start().await;
    let keyless = Client::builder().base_url(api.server.uri()).build();
    list(&keyless).await.unwrap();
    assert_eq!(header(&api.requests().await[0], "authorization"), None);
}

// ---------------------------------------------------------------------------
// The in-flight slot is freed however an exchange ends
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_panicking_provider_does_not_block_the_next_exchange() {
    let endpoint = TokenEndpoint::start().await;
    let api = Api::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let panics_once = {
        let calls = calls.clone();
        move |_: String| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                assert!(call > 0, "a bug in the provider");
                Ok::<_, ProviderError>("assertion-1".to_owned())
            }
        }
    };
    let credentials = credentials(&endpoint)
        .identity_token_provider(panics_once)
        .build()
        .unwrap();
    let client = client(&api, &credentials);

    let error = wif_error(list(&client).await);
    assert_eq!(error.code, "exchange_failed");
    assert_eq!(waiting(&credentials), 0);

    list(&client).await.unwrap();
    assert_eq!(endpoint.count().await, 1);
    assert_eq!(api.bearers().await, ["Bearer access-1"]);
}

#[test]
fn a_runtime_dropped_mid_exchange_does_not_block_the_next_exchange() {
    // The mocks live on a runtime that outlasts the one being dropped.
    let host = tokio::runtime::Runtime::new().unwrap();
    let endpoint = host.block_on(TokenEndpoint::start());
    let credentials = credentials(&endpoint).build().unwrap();

    // Poll `resolve` once, which spawns the exchange, then drop the runtime
    // before the exchange task has run at all.
    let doomed = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    doomed.block_on(async {
        assert!(credentials.resolve().now_or_never().is_none());
    });
    drop(doomed);
    assert!(credentials.inner.lock().inflight.is_none());

    let snapshot = host.block_on(credentials.resolve()).unwrap();
    assert_eq!(snapshot.generation, 1);
    assert_eq!(snapshot.headers[AUTHORIZATION], "Bearer access-1");
    assert_eq!(host.block_on(endpoint.count()), 1);
}

#[test]
fn resolving_outside_a_tokio_runtime_is_an_error_and_leaves_nothing_behind() {
    let host = tokio::runtime::Runtime::new().unwrap();
    let endpoint = host.block_on(TokenEndpoint::start());
    let credentials = credentials(&endpoint).build().unwrap();

    let outcome = credentials.resolve().now_or_never();

    match outcome {
        Some(Err(Error::WorkloadIdentity(error))) => {
            assert_eq!(error.code, "exchange_failed");
            assert!(error.to_string().contains("Tokio runtime"), "{error}");
        }
        other => panic!("expected an exchange_failed error, got {other:?}"),
    }
    assert!(credentials.inner.lock().inflight.is_none());
    assert_eq!(host.block_on(credentials.resolve()).unwrap().generation, 1);
}

#[tokio::test]
async fn an_unusable_expires_in_is_treated_as_300_seconds() {
    // Not a number, not positive, too small to count, too large for a
    // `Duration`, and too large to add to the clock.
    for expires_in in [
        json!("300"),
        json!(0),
        json!(-5),
        json!(1e-12),
        json!(1e30),
        json!(1.8e19),
    ] {
        let success = |n: u32| {
            Reply::Raw(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": format!("access-{n}"),
                "token_type": "Bearer",
                "expires_in": expires_in,
            })))
        };
        let endpoint = TokenEndpoint::scripted(vec![success(1), success(2)]).await;
        assert_refreshes_between(endpoint, 239, 241).await;
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[test]
fn missing_settings_are_errors_at_construction() {
    let provider = |_: String| async { Ok::<_, ProviderError>("assertion-1".to_owned()) };
    let complete = || {
        WorkloadIdentityCredentials::builder()
            .client_id(CLIENT_ID)
            .token_url("https://auth.example.test/oauth2/token")
            .environment_id(ENVIRONMENT_ID)
            .identity_token_provider(provider)
    };
    assert!(complete().build().is_ok());

    let cases: [(WorkloadIdentityCredentialsBuilder, &str); 4] = [
        (complete().client_id(""), "client_id is required"),
        (
            complete().token_url("auth.example.test/oauth2/token"),
            "token_url must be an absolute https URL",
        ),
        (
            complete().environment_id("bad\nvalue"),
            "environment_id cannot be sent as an HTTP header",
        ),
        (
            WorkloadIdentityCredentials::builder()
                .client_id(CLIENT_ID)
                .token_url("https://auth.example.test/oauth2/token")
                .environment_id(ENVIRONMENT_ID),
            "identity_token_provider is required",
        ),
    ];
    for (builder, description) in cases {
        let error = builder.build().unwrap_err();
        assert_eq!(error.code, "invalid_configuration");
        assert_eq!(error.description, description);
        assert!(!error.hint.is_empty());
    }
}

#[tokio::test]
async fn the_token_url_defaults_to_the_signin_endpoint() {
    let unset = WorkloadIdentityCredentials::builder();
    // An empty string counts as not set.
    let empty = WorkloadIdentityCredentials::builder().token_url("");

    for builder in [unset, empty] {
        let transport = ScriptedTransport::new(vec![token_response()]);
        let credentials = builder
            .client_id(CLIENT_ID)
            .identity_token_provider(provider("assertion-1", &Arc::default()))
            .transport(transport.clone())
            .build()
            .unwrap();

        credentials.resolve().await.unwrap();

        assert_eq!(transport.urls(), ["https://signin.workos.com/oauth2/token"]);
    }
}

#[tokio::test]
async fn a_token_url_that_is_set_replaces_the_default() {
    let transport = ScriptedTransport::new(vec![token_response()]);
    let credentials = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url("https://auth.example.test/oauth2/token")
        .identity_token_provider(provider("assertion-1", &Arc::default()))
        .transport(transport.clone())
        .build()
        .unwrap();

    credentials.resolve().await.unwrap();

    assert_eq!(transport.urls(), ["https://auth.example.test/oauth2/token"]);
}

#[tokio::test]
async fn a_callback_gets_the_audience_of_the_client_on_every_attempt() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recording = {
        let seen = seen.clone();
        move |audience: String| {
            seen.lock().unwrap().push(audience);
            async { Ok::<_, ProviderError>("assertion-1".to_owned()) }
        }
    };
    // The first attempt gets a 503, so the exchange calls the provider again.
    let transport = ScriptedTransport::new(vec![unavailable(None), token_response()]);
    let credentials = WorkloadIdentityCredentials::builder()
        .client_id("client_01ABC")
        .identity_token_provider(recording)
        .transport(transport.clone())
        .sleeper(|_| async {}.boxed())
        .build()
        .unwrap();

    credentials.resolve().await.unwrap();

    // The audience comes from the client ID. No setting names it.
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "urn:workos:client:client_01ABC",
            "urn:workos:client:client_01ABC"
        ]
    );
}

/// A provider written as a type, as the platform crates write theirs. Its
/// token names the audience it was asked for.
struct TokenForAudience;

#[async_trait]
impl IdentityTokenProvider for TokenForAudience {
    async fn token(&self, audience: &str) -> Result<String, ProviderError> {
        Ok(format!("jwt-for-{audience}"))
    }
}

#[tokio::test]
async fn a_provider_type_gets_the_audience_of_the_client() {
    let transport = ScriptedTransport::new(vec![token_response()]);
    let credentials = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .identity_token_provider(TokenForAudience)
        .transport(transport.clone())
        .build()
        .unwrap();

    credentials.resolve().await.unwrap();

    assert_eq!(
        transport.assertions(),
        ["jwt-for-urn:workos:client:client_wif_test"]
    );
    // `Debug` shows the audience, for a caller who must find why a token was
    // refused.
    assert!(
        format!("{credentials:?}").contains(r#"audience: "urn:workos:client:client_wif_test""#)
    );
}

#[tokio::test]
async fn token_file_does_not_use_the_audience() {
    let file = std::env::temp_dir().join(format!("workos-wif-audience-{}", std::process::id()));
    std::fs::write(&file, "assertion-file\n").unwrap();

    // The token is the one in the file, whatever the audience.
    for audience in [AUDIENCE, "another-audience", ""] {
        assert_eq!(
            token_file(&file).token(audience).await.unwrap(),
            "assertion-file"
        );
    }
    std::fs::remove_file(&file).unwrap();
}

/// Credentials that are complete apart from the token URL, built the way an
/// application builds them: without the tests' own `allow_http_token_url`.
fn with_token_url(token_url: &str) -> Result<WorkloadIdentityCredentials, WorkloadIdentityError> {
    WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url(token_url)
        .environment_id(ENVIRONMENT_ID)
        .identity_token_provider(|_: String| async {
            Ok::<_, ProviderError>("assertion-1".to_owned())
        })
        .build()
}

fn assert_token_url_is_refused(token_url: &str) {
    let error = match with_token_url(token_url) {
        Err(error) => error,
        Ok(_) => panic!("{token_url:?} was accepted"),
    };
    assert_eq!(error.code, "invalid_configuration", "{token_url:?}");
    assert_eq!(
        error.description, "token_url must be an absolute https URL",
        "{token_url:?}"
    );
}

#[test]
fn an_http_token_url_is_refused() {
    assert_token_url_is_refused("http://example.com/oauth2/token");
    assert_token_url_is_refused("HTTP://example.com/oauth2/token");

    // The message is `<code>: <hint> <description>`, and it does not repeat
    // the URL, which can hold a user name and password.
    let message = with_token_url("http://user:secret@example.com/oauth2/token")
        .unwrap_err()
        .to_string();
    assert!(message.starts_with("invalid_configuration: "), "{message}");
    assert!(
        message.ends_with(" token_url must be an absolute https URL"),
        "{message}"
    );
    assert!(!message.contains("example.com"), "{message}");
    assert!(!message.contains("secret"), "{message}");
}

#[test]
fn an_http_token_url_is_refused_for_localhost_and_loopback_addresses_too() {
    for token_url in [
        "http://localhost:8080/oauth2/token",
        "http://localhost/oauth2/token",
        "http://127.0.0.1/oauth2/token",
        "http://127.0.0.1:8080/oauth2/token",
        "http://[::1]/oauth2/token",
        "http://[::1]:8080/oauth2/token",
    ] {
        assert_token_url_is_refused(token_url);
    }
}

#[tokio::test]
async fn a_mock_token_url_is_refused_without_the_test_only_switch() {
    let endpoint = TokenEndpoint::start().await;

    assert_token_url_is_refused(&endpoint.url());

    assert_eq!(endpoint.count().await, 0);
}

#[test]
fn a_token_url_with_no_host_is_refused() {
    for token_url in [
        "https://",
        "https:",
        "https://:443/oauth2/token",
        "https://?audience=workos",
        // The `url` crate reads each of these four as `https://oauth2/token`.
        "https:///oauth2/token",
        "https:////oauth2/token",
        "https:/oauth2/token",
        "https:oauth2/token",
        // And these two as `https://auth.example.test/oauth2/token`.
        "https://\\auth.example.test/oauth2/token",
        "https://\t/auth.example.test/oauth2/token",
    ] {
        assert_token_url_is_refused(token_url);
    }
}

#[test]
fn a_token_url_with_no_scheme_or_another_scheme_is_refused() {
    for token_url in [
        "auth.example.test/oauth2/token",
        "//auth.example.test/oauth2/token",
        "/oauth2/token",
        "localhost:8080/oauth2/token",
        "ftp://auth.example.test/oauth2/token",
        "ws://auth.example.test/oauth2/token",
        "wss://auth.example.test/oauth2/token",
        "file:///run/workos/token-url",
        "httpss://auth.example.test/oauth2/token",
        " https://auth.example.test/oauth2/token",
    ] {
        assert_token_url_is_refused(token_url);
    }
}

#[test]
fn an_https_token_url_is_accepted_whatever_the_case_of_the_scheme() {
    for token_url in [
        "https://auth.example.test/oauth2/token",
        "HTTPS://auth.example.test/oauth2/token",
        "HttpS://AUTH.example.test/oauth2/token",
        "https://auth.example.test:8443/oauth2/token?audience=workos",
        "https://localhost:8443/oauth2/token",
        "https://127.0.0.1/oauth2/token",
        "https://[::1]:8443/oauth2/token",
    ] {
        let credentials = match with_token_url(token_url) {
            Ok(credentials) => credentials,
            Err(error) => panic!("{token_url:?} was refused: {error}"),
        };
        // Kept as written. The HTTP client is what reads it.
        assert_eq!(credentials.inner.exchange.token_url, token_url);
    }
}

#[test]
fn a_token_url_with_a_user_name_or_a_password_is_refused() {
    const DESCRIPTION: &str = "token_url must not contain a user name or password";
    for token_url in [
        "https://user:secret@auth.example.test/oauth2/token",
        "HTTPS://user:secret@auth.example.test/oauth2/token",
        "https://user@auth.example.test/oauth2/token",
        "https://:secret@auth.example.test/oauth2/token",
        "https://user:@auth.example.test/oauth2/token",
        "https://user:secret@auth.example.test:8443/oauth2/token",
        "https://user%40example.test:secret@auth.example.test/oauth2/token",
    ] {
        let error = match with_token_url(token_url) {
            Err(error) => error,
            Ok(_) => panic!("{token_url:?} was accepted"),
        };
        assert_eq!(error.code, "invalid_configuration", "{token_url:?}");
        assert_eq!(error.description, DESCRIPTION, "{token_url:?}");
        // The error does not repeat the URL.
        let rendered = every_rendering(&error);
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(!rendered.contains("example.test"), "{rendered}");
    }

    // The same rule with the tests' own `http` switch on.
    let error = WorkloadIdentityCredentials::builder()
        .client_id(CLIENT_ID)
        .token_url("http://user:secret@127.0.0.1:8080/oauth2/token")
        .allow_http_token_url()
        .identity_token_provider(|_: String| async {
            Ok::<_, ProviderError>("assertion-1".to_owned())
        })
        .build()
        .unwrap_err();
    assert_eq!(error.description, DESCRIPTION);

    // An `@` after the authority is not a user name.
    for token_url in [
        "https://auth.example.test/oauth2/token?login_hint=user@example.test",
        "https://auth.example.test/@user:secret/oauth2/token",
    ] {
        let credentials = match with_token_url(token_url) {
            Ok(credentials) => credentials,
            Err(error) => panic!("{token_url:?} was refused: {error}"),
        };
        assert_eq!(credentials.inner.exchange.token_url, token_url);
    }
}

#[test]
fn the_test_only_switch_lets_through_http_and_nothing_else() {
    let allowing_http = |token_url: &str| {
        WorkloadIdentityCredentials::builder()
            .client_id(CLIENT_ID)
            .token_url(token_url)
            .allow_http_token_url()
            .identity_token_provider(|_: String| async {
                Ok::<_, ProviderError>("assertion-1".to_owned())
            })
            .build()
    };

    assert!(allowing_http("http://127.0.0.1:8080/oauth2/token").is_ok());
    assert!(allowing_http("https://auth.example.test/oauth2/token").is_ok());
    for token_url in [
        "127.0.0.1:8080/oauth2/token",
        "http:///oauth2/token",
        "http://",
        "ftp://127.0.0.1/oauth2/token",
    ] {
        let error = match allowing_http(token_url) {
            Err(error) => error,
            Ok(_) => panic!("{token_url:?} was accepted"),
        };
        assert_eq!(error.description, "token_url must be an absolute https URL");
    }
}

#[test]
fn an_environment_id_that_is_left_out_or_empty_is_not_set() {
    let provider = |_: String| async { Ok::<_, ProviderError>("assertion-1".to_owned()) };
    let without_environment = || {
        WorkloadIdentityCredentials::builder()
            .client_id(CLIENT_ID)
            .token_url("https://auth.example.test/oauth2/token")
            .identity_token_provider(provider)
    };

    for builder in [
        // Left out.
        without_environment(),
        // Set to an empty string.
        without_environment().environment_id(""),
    ] {
        let credentials = builder.build().unwrap();
        assert!(credentials.inner.environment_id.is_none());
    }
}

#[test]
fn refresh_threshold_is_the_shorter_of_60_seconds_and_20_percent() {
    assert_eq!(
        refresh_threshold(Duration::from_secs(300)),
        Duration::from_secs(60)
    );
    assert_eq!(
        refresh_threshold(Duration::from_secs(3600)),
        Duration::from_secs(60)
    );
    assert_eq!(
        refresh_threshold(Duration::from_secs(100)),
        Duration::from_secs(20)
    );
}

#[tokio::test]
async fn unreadable_success_responses_are_invalid_response() {
    let api = Api::start().await;
    for reply in [
        ResponseTemplate::new(200).set_body_string("not json"),
        ResponseTemplate::new(200).set_body_json(json!({ "token_type": "Bearer" })),
        ResponseTemplate::new(200).set_body_json(json!({ "access_token": "" })),
        ResponseTemplate::new(404).set_body_string("not found"),
    ] {
        let endpoint = TokenEndpoint::scripted(vec![Reply::Raw(reply)]).await;
        let credentials = credentials(&endpoint).build().unwrap();
        let error = wif_error(list(&client(&api, &credentials)).await);
        assert_eq!(error.code, "invalid_response");
        assert_eq!(endpoint.count().await, 1);
    }
}

#[tokio::test]
async fn a_retried_status_reports_the_oauth_code_from_its_body() {
    let api = Api::start().await;
    let busy = || {
        Reply::Raw(ResponseTemplate::new(503).set_body_json(json!({
            "error": "temporarily_unavailable",
            "error_description": "x".repeat(600),
        })))
    };
    let endpoint = TokenEndpoint::scripted((0..10).map(|_| busy()).collect()).await;
    let credentials = credentials(&endpoint).build().unwrap();

    let error = wif_error(list(&client(&api, &credentials)).await);

    // The status is checked before the body, so the 503 is retried; the code
    // comes from the last body, the hint is the one for that code, and the
    // description is cut to 500 characters.
    assert_eq!(endpoint.count().await, 4);
    assert_eq!(error.code, "temporarily_unavailable");
    assert_ne!(
        error.hint,
        error::DEFAULT_HINT,
        "temporarily_unavailable should have its own hint"
    );
    assert!(error.hint.ends_with("Try again later."), "{}", error.hint);
    assert_eq!(error.description.chars().count(), 500);
}

#[test]
fn the_invalid_grant_hint_names_the_audience_of_the_client() {
    let error = WorkloadIdentityError::from_token_endpoint("invalid_grant", "", "");

    // The server refuses `https://api.workos.com` as an audience. That value
    // is the resource.
    assert!(
        error.hint.contains("urn:workos:client:<client_id>"),
        "{}",
        error.hint
    );
    assert!(!error.hint.contains("api.workos.com"), "{}", error.hint);
}

// ---------------------------------------------------------------------------
// Calls that send the API key as the OAuth client secret
// ---------------------------------------------------------------------------

/// 64 hex characters: a 32-byte key for sealing a session.
const SESSION_PASSWORD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// What a call that needs an API key tells a workload identity client.
fn needs_an_api_key(method: &str) -> String {
    format!(
        "{method} needs an API key: this request sends it as the client secret. \
         A client that authenticates with workload identity has no API key, \
         so use a client built with one for this call."
    )
}

/// A workload identity client, with everything a request from it would
/// touch.
struct WorkloadClient {
    client: Client,
    provider_calls: Arc<AtomicUsize>,
    endpoint: TokenEndpoint,
    api: Api,
}

impl WorkloadClient {
    async fn start() -> Self {
        let endpoint = TokenEndpoint::start().await;
        let api = Api::start().await;
        let provider_calls = Arc::new(AtomicUsize::new(0));
        let credentials = credentials(&endpoint)
            .identity_token_provider(provider("assertion-1", &provider_calls))
            .build()
            .unwrap();
        Self {
            client: client(&api, &credentials),
            provider_calls,
            endpoint,
            api,
        }
    }

    /// Checks that `result` is the refusal naming `method`, and that nothing
    /// was sent on the way to it: no identity token was fetched, no exchange
    /// ran and the API received no request.
    async fn assert_refused(&self, method: &str, result: Result<(), Error>) {
        match result {
            Err(Error::Builder(message)) => assert_eq!(message, needs_an_api_key(method)),
            other => panic!("expected a configuration error, got {other:?}"),
        }
        assert_eq!(self.provider_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.endpoint.count().await, 0);
        assert!(self.api.requests().await.is_empty());
    }
}

/// A sealed session cookie that holds a refresh token.
fn sealed_session() -> String {
    let session = SessionData {
        access_token: "session-access".into(),
        refresh_token: "session-refresh".into(),
        user: None,
        impersonator: None,
    };
    seal_session(&session, SESSION_PASSWORD).unwrap()
}

/// A mock API that answers the sign-in and SSO token endpoints.
async fn sign_in_api() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path("/user_management/authenticate"))
        .respond_with(ResponseTemplate::new(200).set_body_string(include_str!(
            "../../tests/fixtures/authenticate_response.json"
        )))
        .mount(&server)
        .await;
    Mock::given(path("/sso/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(include_str!("../../tests/fixtures/sso_token_response.json")),
        )
        .mount(&server)
        .await;
    server
}

fn json_body(request: &Request) -> serde_json::Value {
    serde_json::from_slice(&request.body).unwrap()
}

#[test]
fn client_secret_is_the_api_key_for_a_client_built_with_one() {
    let client = Client::builder().api_key("sk_test_static").build();

    assert_eq!(
        client.client_secret("authenticate_with_password").unwrap(),
        Some("sk_test_static")
    );
}

#[test]
fn client_secret_is_left_out_for_a_public_client() {
    // No API key and no credentials: the request carries no secret.
    let client = Client::builder().client_id("client_public").build();
    assert_eq!(
        client.client_secret("authenticate_with_code").unwrap(),
        None
    );

    let public = PublicClient::new("client_public");
    assert_eq!(
        public
            .client()
            .client_secret("authenticate_with_code")
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn client_secret_is_refused_for_a_workload_identity_client() {
    let workload = WorkloadClient::start().await;

    let result = workload.client.client_secret("authenticate_with_password");

    // The whole message, written out once.
    match &result {
        Err(Error::Builder(message)) => assert_eq!(
            message,
            "authenticate_with_password needs an API key: this request sends it as the \
             client secret. A client that authenticates with workload identity has no API \
             key, so use a client built with one for this call."
        ),
        other => panic!("expected a configuration error, got {other:?}"),
    }
    workload
        .assert_refused("authenticate_with_password", result.map(|_| ()))
        .await;
}

/// The generated sign-in methods ask the client for the secret, so a workload
/// identity client is refused before the provider, the token endpoint, or the
/// API is called.
#[tokio::test]
async fn sign_in_methods_are_refused_for_a_workload_identity_client() {
    let workload = WorkloadClient::start().await;

    let result = workload
        .client
        .user_management()
        .authenticate_with_password(
            crate::resources::user_management::AuthenticateWithPasswordParams {
                email: "user@example.com".into(),
                password: "password".into(),
                invitation_token: None,
                ip_address: None,
                device_id: None,
                user_agent: None,
                signals_id: None,
                radar_auth_attempt_id: None,
            },
        )
        .await;

    workload
        .assert_refused("authenticate_with_password", result.map(|_| ()))
        .await;
}

#[tokio::test]
async fn authkit_pkce_code_exchange_is_refused_for_a_workload_identity_client() {
    let workload = WorkloadClient::start().await;

    let result = workload
        .client
        .authkit()
        .pkce_code_exchange(AuthKitPkceCodeExchangeParams {
            code: "code_1".into(),
            code_verifier: "verifier_1".into(),
        })
        .await;

    workload
        .assert_refused("pkce_code_exchange", result.map(|_| ()))
        .await;
}

#[tokio::test]
async fn sso_pkce_code_exchange_is_refused_for_a_workload_identity_client() {
    let workload = WorkloadClient::start().await;

    let result = workload
        .client
        .sso_helpers()
        .pkce_code_exchange(SsoPkceCodeExchangeParams {
            code: "code_1".into(),
            code_verifier: "verifier_1".into(),
        })
        .await;

    workload
        .assert_refused("pkce_code_exchange", result.map(|_| ()))
        .await;
}

#[tokio::test]
async fn session_refresh_is_refused_for_a_workload_identity_client() {
    let workload = WorkloadClient::start().await;

    let result = workload
        .client
        .session(sealed_session(), SESSION_PASSWORD)
        .refresh(SessionRefreshOptions::default())
        .await;

    workload.assert_refused("refresh", result.map(|_| ())).await;
}

#[tokio::test]
async fn a_public_client_still_exchanges_a_pkce_code_and_refreshes_a_session() {
    let server = sign_in_api().await;
    let public = PublicClient::with_base_url("client_public", server.uri());
    let client = public.client();

    let authkit = client
        .authkit()
        .pkce_code_exchange(AuthKitPkceCodeExchangeParams {
            code: "code_1".into(),
            code_verifier: "verifier_1".into(),
        })
        .await
        .unwrap();
    let sso = client
        .sso_helpers()
        .pkce_code_exchange(SsoPkceCodeExchangeParams {
            code: "code_2".into(),
            code_verifier: "verifier_2".into(),
        })
        .await
        .unwrap();
    let refreshed = client
        .session(sealed_session(), SESSION_PASSWORD)
        .refresh(SessionRefreshOptions::default())
        .await
        .unwrap();

    assert_eq!(authkit.user.id, "user_01E4ZCR3C56J083X43JQXF3JK5");
    assert_eq!(sso.profile.id, "prof_01DMC79VCBZ0NY2099737PSVF1");
    assert!(refreshed.authenticated);

    // The bodies are the ones a client with no API key has always sent: the
    // secret is there and empty.
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].url.path(), "/user_management/authenticate");
    assert_eq!(
        json_body(&requests[0]),
        json!({
            "grant_type": "authorization_code",
            "client_id": "client_public",
            "client_secret": "",
            "code": "code_1",
            "code_verifier": "verifier_1",
        })
    );
    assert_eq!(requests[1].url.path(), "/sso/token");
    assert_eq!(
        json_body(&requests[1]),
        json!({
            "grant_type": "authorization_code",
            "client_id": "client_public",
            "client_secret": "",
            "code": "code_2",
            "code_verifier": "verifier_2",
        })
    );
    assert_eq!(requests[2].url.path(), "/user_management/authenticate");
    assert_eq!(
        json_body(&requests[2]),
        json!({
            "grant_type": "refresh_token",
            "client_id": "client_public",
            "client_secret": "",
            "refresh_token": "session-refresh",
            "organization_id": null,
        })
    );
    for request in &requests {
        assert_eq!(header(request, "authorization"), None);
    }
}

#[tokio::test]
async fn a_client_with_an_api_key_still_sends_it_as_the_client_secret() {
    let server = sign_in_api().await;
    let client = Client::builder()
        .api_key("sk_test_static")
        .client_id("client_key")
        .base_url(server.uri())
        .build();

    client
        .authkit()
        .pkce_code_exchange(AuthKitPkceCodeExchangeParams {
            code: "code_1".into(),
            code_verifier: "verifier_1".into(),
        })
        .await
        .unwrap();
    client
        .sso_helpers()
        .pkce_code_exchange(SsoPkceCodeExchangeParams {
            code: "code_2".into(),
            code_verifier: "verifier_2".into(),
        })
        .await
        .unwrap();
    let refreshed = client
        .session(sealed_session(), SESSION_PASSWORD)
        .refresh(SessionRefreshOptions::default())
        .await
        .unwrap();
    assert!(refreshed.authenticated);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(json_body(request)["client_secret"], "sk_test_static");
    }
}
