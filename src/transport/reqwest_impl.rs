// @oagen-ignore-file
//! Default `reqwest`-backed [`HttpTransport`] impl.
//!
//! Gated by the `reqwest` Cargo feature (default-on).

use std::time::Duration;

use async_trait::async_trait;

use super::{HttpRequest, HttpResponse, HttpTransport, TransportError};

/// Default transport. Wraps a [`reqwest::Client`].
#[derive(Clone)]
pub struct ReqwestTransport {
    inner: reqwest::Client,
}

impl ReqwestTransport {
    /// Build a transport from an existing `reqwest::Client` — useful when you
    /// want to share a connection pool with other code.
    ///
    /// The client must be a `reqwest` 0.13 client. This crate uses `reqwest`
    /// 0.13, and a client from a different `reqwest` version has a different
    /// type. The compiler then gives error E0308.
    pub fn from_client(client: reqwest::Client) -> Self {
        Self { inner: client }
    }

    /// Build a transport with the given request timeout and an empty default
    /// header map. Used by [`crate::ClientBuilder::build`] when no custom
    /// transport is supplied.
    ///
    /// Panics if the platform TLS backend cannot be initialized — matches the
    /// behavior of [`reqwest::Client::new`].
    ///
    /// With the `rustls-tls` feature, `reqwest` gets the root certificates from
    /// the trust store of the operating system. On Linux, this function panics
    /// if the system has no CA certificates.
    #[allow(clippy::expect_used)]
    pub fn with_timeout(timeout: Duration) -> Self {
        let inner = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .expect("reqwest client builder failed");
        Self { inner }
    }

    /// Build a transport that never follows a redirect. Used for the workload
    /// identity token exchange, which must not re-send its assertion to
    /// wherever a `Location` header points.
    pub(crate) fn without_redirects(timeout: Duration) -> Result<Self, reqwest::Error> {
        let inner = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { inner })
    }
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::from_client(reqwest::Client::new())
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut builder = self.inner.request(req.method, &req.url);
        for (name, value) in req.headers.iter() {
            builder = builder.header(name.clone(), value.clone());
        }
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        let resp = builder.send().await.map_err(map_err)?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.bytes().await.map_err(map_err)?;
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn map_err(e: reqwest::Error) -> TransportError {
    if e.is_connect() {
        TransportError::connect(e)
    } else if e.is_timeout() {
        TransportError::timeout(e)
    } else {
        TransportError::other(e)
    }
}
