// @oagen-ignore-file
//! JWKS helper (H13) — JWKS URL builder + fetch + cache.

use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::USER_AGENT;
use http::{HeaderMap, HeaderValue, Method};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::{Mutex, RwLock, watch};

use crate::client::{Client, DEFAULT_BASE_URL};
use crate::error::Error;
use crate::transport::{HttpRequest, SharedTransport};

/// A single JSON Web Key (RFC 7517). Common metadata fields are typed; the
/// remainder of the key material (e.g. `n`/`e` for RSA, `x`/`y`/`crv` for EC,
/// `k` for symmetric keys) is preserved verbatim under `other` so callers can
/// feed it into their JWT library of choice.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    #[serde(flatten)]
    pub other: serde_json::Map<String, serde_json::Value>,
}

/// A JWK Set (RFC 7517 §5).
///
/// Deserialization ignores each entry of `keys` that is not a JWK object or
/// that has a typed member with an incorrect JSON type. Thus one entry that
/// the SDK cannot use does not make the other keys unavailable.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct JwkSet {
    #[serde(deserialize_with = "usable_jwks")]
    pub keys: Vec<Jwk>,
}

// RFC 7517 §5 tells implementations to ignore the keys in a set that they do
// not understand or that are malformed. `keys` itself must be an array.
fn usable_jwks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Jwk>, D::Error> {
    let entries = Vec::<serde_json::Value>::deserialize(deserializer)?;
    Ok(entries
        .into_iter()
        .filter_map(|entry| serde_json::from_value(entry).ok())
        .collect())
}

/// The minimum time between two JWKS refreshes that an unknown `kid` starts.
const KID_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Builds the JWKS URL for `client_id` against `base_url` (defaulting when empty).
pub fn jwks_url(base_url: &str, client_id: &str) -> String {
    let base = if base_url.is_empty() {
        DEFAULT_BASE_URL
    } else {
        base_url
    };
    format!("{base}/sso/jwks/{client_id}")
}

#[derive(Clone)]
struct Cached {
    set: Arc<JwkSet>,
    fetched_at: Instant,
    /// `true` when a refresh fetched this set. `false` for a usual fetch.
    refreshed: bool,
}

// Only callers overlapping an active fetch share its outcome. The sender is
// owned by the fetching caller, so cancellation also wakes all waiters.
type SharedFetch = watch::Receiver<Option<Result<Arc<JwkSet>, String>>>;

/// Caches the JWKS for a given client. Default TTL 10 minutes.
pub struct JwksHelper {
    transport: SharedTransport,
    url: String,
    ttl: Duration,
    kid_refresh_cooldown: Duration,
    cache: RwLock<Option<Cached>>,
    /// The in-flight fetch, if any. Cleared once that fetch completes, so a
    /// finished fetch is never mistaken for an active one.
    fetch_lock: Mutex<Option<SharedFetch>>,
}

impl JwksHelper {
    /// Build a JWKS helper that uses the supplied transport.
    pub fn with_transport(
        transport: SharedTransport,
        base_url: impl AsRef<str>,
        client_id: impl AsRef<str>,
    ) -> Self {
        Self {
            transport,
            url: jwks_url(base_url.as_ref(), client_id.as_ref()),
            ttl: Duration::from_secs(600),
            kid_refresh_cooldown: KID_REFRESH_COOLDOWN,
            cache: RwLock::new(None),
            fetch_lock: Mutex::new(None),
        }
    }

    /// Construct a JWKS helper from a client — reuses the client's transport.
    pub fn from_client(client: &Client) -> Self {
        Self::with_transport(client.transport(), client.base_url(), client.client_id())
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Returns the JWKS URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Fetches (and caches) the JWKS. A subsequent call within `ttl` returns
    /// the cached set without making a network request.
    pub async fn fetch(&self) -> Result<Arc<JwkSet>, Error> {
        if let Some(c) = self.cache.read().await.as_ref()
            && c.fetched_at.elapsed() < self.ttl
        {
            return Ok(c.set.clone());
        }
        self.fetch_or_refresh(false, None, Duration::ZERO).await
    }

    async fn fetch_or_refresh(
        &self,
        refresh: bool,
        previous: Option<&Arc<JwkSet>>,
        cooldown: Duration,
    ) -> Result<Arc<JwkSet>, Error> {
        let mut guard = self.fetch_lock.lock().await;
        // Only a fetch whose sender is still alive is in flight. A completed
        // fetch clears the slot below; a cancelled one leaves a closed channel,
        // which `has_changed` reports as an error. Neither is shared.
        if let Some(active) = guard.as_ref()
            && active.has_changed().is_ok()
        {
            let mut completion = active.clone();
            drop(guard);
            loop {
                if let Some(result) = completion.borrow_and_update().clone() {
                    return result.map_err(Error::Jwt);
                }
                completion
                    .changed()
                    .await
                    .map_err(|_| Error::Jwt("JWKS fetch cancelled".into()))?;
            }
        }
        // A successful fetch may have replaced the caller's observed keys. A
        // refresh also uses the cached keys while the cooldown of the last
        // successful refresh continues.
        if let Some(c) = self.cache.read().await.as_ref()
            && c.fetched_at.elapsed() < self.ttl
            && (!refresh
                || !previous.is_some_and(|set| Arc::ptr_eq(set, &c.set))
                || (c.refreshed && c.fetched_at.elapsed() < cooldown))
        {
            return Ok(c.set.clone());
        }
        let (completion, receiver) = watch::channel(None);
        *guard = Some(receiver.clone());
        drop(guard);

        let result = self.fetch_and_cache(refresh).await;
        completion.send_replace(Some(
            result.as_ref().map(Arc::clone).map_err(ToString::to_string),
        ));
        // Waiters that overlapped this fetch hold their own receivers and are
        // the only callers to consume this attempt's outcome. Close the channel
        // and clear the slot so later callers fetch current keys rather than
        // finding a completed fetch. A newer fetch may already own the slot.
        drop(completion);
        let mut guard = self.fetch_lock.lock().await;
        if guard
            .as_ref()
            .is_some_and(|stored| stored.same_channel(&receiver))
        {
            *guard = None;
        }
        result
    }

    // Only the active fetch calls this. Keep the last known-good cache
    // available to readers until a replacement has been fetched and parsed.
    async fn fetch_and_cache(&self, refreshed: bool) -> Result<Arc<JwkSet>, Error> {
        let req = HttpRequest {
            method: Method::GET,
            url: self.url.clone(),
            // The request identifies the SDK version. It has no API key.
            headers: HeaderMap::from_iter([(
                USER_AGENT,
                HeaderValue::from_static(concat!("workos-rust/", env!("CARGO_PKG_VERSION"))),
            )]),
            body: None,
        };
        let resp = self.transport.execute(req).await.map_err(Error::Network)?;
        if !resp.status.is_success() {
            return Err(Error::Api(Box::new(crate::error::ApiError::from_response(
                resp.status.as_u16(),
                &resp.headers,
                &resp.body,
            ))));
        }
        let set: JwkSet = serde_json::from_slice(&resp.body).map_err(Error::from)?;
        let arc = Arc::new(set);
        let mut guard = self.cache.write().await;
        *guard = Some(Cached {
            set: arc.clone(),
            fetched_at: Instant::now(),
            refreshed,
        });
        Ok(arc)
    }

    /// Refresh the cache, preserving cached keys on failure. Concurrent calls
    /// share the in-flight result, including failures, rather than refetching.
    pub async fn refresh(&self) -> Result<Arc<JwkSet>, Error> {
        let previous = self.cache.read().await.as_ref().map(|c| c.set.clone());
        self.fetch_or_refresh(true, previous.as_ref(), Duration::ZERO)
            .await
    }

    /// Refresh only if the caller's observed key set has not been replaced.
    /// Session verification calls this for a `kid` that the cached keys do not
    /// have. After a successful refresh, the subsequent calls get the cached
    /// keys until the cooldown ends, so unknown `kid` values cannot cause one
    /// JWKS request for each token. A failed refresh has no cooldown.
    pub(crate) async fn refresh_if_unchanged(
        &self,
        previous: Option<&Arc<JwkSet>>,
    ) -> Result<Arc<JwkSet>, Error> {
        self.fetch_or_refresh(true, previous, self.kid_refresh_cooldown)
            .await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::transport::{HttpResponse, HttpTransport, TransportError};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct YieldingTransport {
        requests: AtomicUsize,
        in_flight: AtomicUsize,
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl HttpTransport for YieldingTransport {
        async fn execute(&self, _: HttpRequest) -> Result<HttpResponse, TransportError> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            // Yield with a request in flight to deterministically expose overlap.
            assert_eq!(self.in_flight.fetch_add(1, Ordering::SeqCst), 0);
            tokio::task::yield_now().await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(TransportError::other("JWKS unavailable"));
            }
            Ok(HttpResponse {
                status: http::StatusCode::OK,
                headers: HeaderMap::new(),
                body: r#"{"keys":[{"kid":"trusted"}]}"#.into(),
            })
        }
    }

    #[tokio::test]
    async fn concurrent_fetches_and_refreshes_share_successful_replacements() {
        let transport = Arc::new(YieldingTransport::default());
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let (a, b, c) = tokio::join!(helper.fetch(), helper.fetch(), helper.fetch());
        let original = a.unwrap();
        assert!(Arc::ptr_eq(&original, &b.unwrap()));
        assert!(Arc::ptr_eq(&original, &c.unwrap()));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 1);

        let (a, b, c) = tokio::join!(helper.refresh(), helper.refresh(), helper.refresh());
        let replacement = a.unwrap();
        assert!(!Arc::ptr_eq(&original, &replacement));
        assert!(Arc::ptr_eq(&replacement, &b.unwrap()));
        assert!(Arc::ptr_eq(&replacement, &c.unwrap()));
        // A caller that observed the old set before this refresh also reuses it.
        assert!(Arc::ptr_eq(
            &replacement,
            &helper.refresh_if_unchanged(Some(&original)).await.unwrap()
        ));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_refreshes_are_shared_and_cached_reads_remain_available() {
        let transport = Arc::new(YieldingTransport::default());
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let original = helper.fetch().await.unwrap();
        transport.fail.store(true, Ordering::SeqCst);
        transport.requests.store(0, Ordering::SeqCst);
        let (a, b, c, cached) = tokio::join!(
            biased;
            helper.refresh(),
            helper.refresh(),
            helper.refresh(),
            async {
                // All refresh futures have been polled, with one still in flight.
                assert_eq!(transport.in_flight.load(Ordering::SeqCst), 1);
                helper.fetch().await.unwrap()
            }
        );
        assert!(matches!(a, Err(Error::Network(_))));
        assert!(matches!(b, Err(Error::Jwt(_))));
        assert!(matches!(c, Err(Error::Jwt(_))));
        assert!(Arc::ptr_eq(&original, &cached));
        assert!(Arc::ptr_eq(&original, &helper.fetch().await.unwrap()));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 1);

        // A later caller retries immediately; failures have no cooldown.
        assert!(matches!(helper.refresh().await, Err(Error::Network(_))));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn completed_fetches_clear_the_slot_so_later_refreshes_fetch_current_keys() {
        let transport = Arc::new(YieldingTransport::default());
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let original = helper.fetch().await.unwrap();
        assert!(helper.fetch_lock.lock().await.is_none());

        // A refresh after a completed fetch reaches the network instead of
        // replaying that fetch's result.
        let replacement = helper.refresh().await.unwrap();
        assert!(!Arc::ptr_eq(&original, &replacement));
        assert!(helper.fetch_lock.lock().await.is_none());
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);

        // A failed fetch clears the slot too and leaves the cache intact.
        transport.fail.store(true, Ordering::SeqCst);
        assert!(helper.refresh().await.is_err());
        assert!(helper.fetch_lock.lock().await.is_none());
        assert!(Arc::ptr_eq(&replacement, &helper.fetch().await.unwrap()));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 3);

        // An expired cache is refetched rather than served from the old fetch.
        transport.fail.store(false, Ordering::SeqCst);
        let expiring = JwksHelper::with_transport(transport.clone(), "", "client_test")
            .with_ttl(Duration::ZERO);
        let first = expiring.fetch().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &expiring.fetch().await.unwrap()));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn failed_initial_fetches_share_failure_but_later_call_retries() {
        let transport = Arc::new(YieldingTransport::default());
        transport.fail.store(true, Ordering::SeqCst);
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let (a, b, c) = tokio::join!(helper.fetch(), helper.fetch(), helper.fetch());
        assert!(a.is_err());
        assert!(b.is_err());
        assert!(c.is_err());
        assert_eq!(transport.requests.load(Ordering::SeqCst), 1);
        assert!(helper.cache.read().await.is_none());

        transport.fail.store(false, Ordering::SeqCst);
        assert!(helper.fetch().await.is_ok());
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn unknown_kid_refreshes_wait_for_the_cooldown_of_the_last_refresh() {
        let transport = Arc::new(YieldingTransport::default());
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let original = helper.fetch().await.unwrap();

        // The first refresh after a usual fetch reaches the network.
        let replacement = helper.refresh_if_unchanged(Some(&original)).await.unwrap();
        assert!(!Arc::ptr_eq(&original, &replacement));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);

        // In the cooldown, more refreshes get the cached keys.
        for _ in 0..3 {
            let cached = helper
                .refresh_if_unchanged(Some(&replacement))
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&replacement, &cached));
        }
        assert!(Arc::ptr_eq(&replacement, &helper.fetch().await.unwrap()));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 2);

        // The public refresh has no cooldown.
        let explicit = helper.refresh().await.unwrap();
        assert!(!Arc::ptr_eq(&replacement, &explicit));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 3);

        // A failed refresh does not start a cooldown.
        let helper = JwksHelper::with_transport(transport.clone(), "", "client_test");
        let original = helper.fetch().await.unwrap();
        transport.fail.store(true, Ordering::SeqCst);
        assert!(helper.refresh_if_unchanged(Some(&original)).await.is_err());
        assert!(helper.refresh_if_unchanged(Some(&original)).await.is_err());
        assert_eq!(transport.requests.load(Ordering::SeqCst), 6);

        // The cooldown stays at its usual value. Only the age of the last
        // refresh changes. Before the end of the cooldown, a refresh gets the
        // cached keys.
        transport.fail.store(false, Ordering::SeqCst);
        let first = helper.refresh_if_unchanged(Some(&original)).await.unwrap();
        assert_eq!(transport.requests.load(Ordering::SeqCst), 7);
        set_cache_age(&helper, KID_REFRESH_COOLDOWN / 2).await;
        let cached = helper.refresh_if_unchanged(Some(&first)).await.unwrap();
        assert!(Arc::ptr_eq(&first, &cached));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 7);

        // When the cooldown is at its end, a refresh reaches the network again.
        set_cache_age(&helper, KID_REFRESH_COOLDOWN).await;
        let second = helper.refresh_if_unchanged(Some(&first)).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(transport.requests.load(Ordering::SeqCst), 8);
    }

    // Sets the age of the cached key set. The cooldown and the TTL do not change.
    async fn set_cache_age(helper: &JwksHelper, age: Duration) {
        let fetched_at = Instant::now().checked_sub(age).unwrap();
        helper.cache.write().await.as_mut().unwrap().fetched_at = fetched_at;
    }

    #[test]
    fn key_set_ignores_entries_that_are_not_usable_jwks() {
        let set: JwkSet = serde_json::from_str(
            r#"{"keys":[
                "text", 42, null, true, [{"kid":"nested"}],
                {"kid":7,"kty":"RSA"},
                {"kid":"kty-is-a-list","kty":["EC"]},
                {"kid":"alg-is-a-number","kty":"EC","alg":256},
                {"kid":"use-is-an-object","kty":"RSA","use":{}},
                {"kid":"rsa","kty":"RSA","alg":"RS256","use":"sig","n":"AQAB","e":"AQAB"},
                {"kid":"ec","kty":"EC","crv":"P-256","x":"AA","y":"AA"},
                {"kid":"okp","kty":"OKP","crv":"Ed25519","x":"AA"},
                {"kid":"akp","kty":"AKP","alg":"ML-DSA-44","pub":"AA"},
                {"kid":"future","kty":"FUTURE","params":{"levels":[1,2,3]}},
                {"kty":"RSA","alg":null,"use":null},
                {}
            ]}"#,
        )
        .unwrap();
        let kids: Vec<_> = set.keys.iter().map(|key| key.kid.as_deref()).collect();
        assert_eq!(
            kids,
            [
                Some("rsa"),
                Some("ec"),
                Some("okp"),
                Some("akp"),
                Some("future"),
                None,
                None
            ]
        );
        // The keys that stay keep their members.
        assert_eq!(set.keys[0].alg.as_deref(), Some("RS256"));
        assert_eq!(set.keys[0].use_.as_deref(), Some("sig"));
        assert_eq!(set.keys[1].other["crv"], "P-256");
        assert_eq!(set.keys[4].other["params"]["levels"][2], 3);
        assert!(set.keys[5].alg.is_none());

        // The `keys` member is necessary, and it must be an array.
        for document in [r#"{}"#, r#"{"keys":{}}"#, r#"{"keys":"rsa"}"#, r#"[]"#] {
            assert!(serde_json::from_str::<JwkSet>(document).is_err());
        }
        assert!(
            serde_json::from_str::<JwkSet>(r#"{"keys":[]}"#)
                .unwrap()
                .keys
                .is_empty()
        );
    }

    #[test]
    fn url_default_base() {
        assert_eq!(
            jwks_url("", "client_123"),
            "https://api.workos.com/sso/jwks/client_123"
        );
    }

    #[test]
    fn url_explicit_base() {
        assert_eq!(
            jwks_url("https://api.example", "client_x"),
            "https://api.example/sso/jwks/client_x"
        );
    }
}
