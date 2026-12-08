// @oagen-ignore-file
//! [`IdentityTokenProvider`] and the providers that ship in the SDK:
//! [`token_file`], [`token_env`], and any closure.

use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;

use async_trait::async_trait;

/// The error an [`IdentityTokenProvider`] returns. Any error type converts
/// into it with `?` or `.into()`.
pub type ProviderError = Box<dyn StdError + Send + Sync + 'static>;

/// Returns the workload's identity token: the JWT its platform issued.
///
/// `audience` is the audience WorkOS accepts for the client:
/// `urn:workos:client:<client_id>`. The SDK makes it from the client ID and
/// passes it on every call. A provider that asks its platform for a token
/// asks for a token with this audience. A provider that reads a token from
/// another place, as [`token_file`] does, does not use the argument. The
/// token it reads must already have this audience.
///
/// The SDK calls the provider once per exchange attempt and retries a failing
/// provider with backoff, so an implementation holds no cache and does no
/// retries of its own. It must never put the token in an error. The SDK trims
/// the whitespace around the token before it sends the token.
///
/// Implemented for any
/// `Fn(String) -> impl Future<Output = Result<String, E>>`, so a callback
/// needs no struct. The argument of the callback is the audience:
///
/// ```
/// use workos::WorkloadIdentityCredentials;
///
/// # async fn fetch_identity_token(_audience: &str) -> std::io::Result<String> {
/// #     Ok(String::new())
/// # }
/// # fn build() -> Result<(), workos::WorkloadIdentityError> {
/// let credentials = WorkloadIdentityCredentials::builder()
///     .client_id("client_123")
///     .environment_id("environment_123")
///     .identity_token_provider(|audience: String| async move {
///         // Ask the platform for a JWT with this audience.
///         fetch_identity_token(&audience).await
///     })
///     .build()?;
/// # let _ = credentials;
/// # Ok(()) }
/// ```
#[async_trait]
pub trait IdentityTokenProvider: Send + Sync {
    /// Return an identity token that has the audience `audience`.
    async fn token(&self, audience: &str) -> Result<String, ProviderError>;
}

#[async_trait]
impl<F, Fut, E> IdentityTokenProvider for F
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: Future<Output = Result<String, E>> + Send,
    E: Into<ProviderError>,
{
    async fn token(&self, audience: &str) -> Result<String, ProviderError> {
        (self)(audience.to_owned()).await.map_err(Into::into)
    }
}

/// What went wrong in [`token_file`] or [`token_env`]. Names the file or the
/// variable, never its contents.
#[derive(Debug)]
struct SourceError(String);

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for SourceError {}

/// Reads the identity token from a file. See [`token_file`].
#[derive(Debug, Clone)]
pub struct TokenFile {
    path: PathBuf,
}

/// An [`IdentityTokenProvider`] that reads the token from `path`.
///
/// Use it for a file that another process writes, such as a sidecar or an
/// earlier CI step that fetches a new token. The file is read again on every
/// exchange, so a rewritten file is picked up without a restart. Surrounding
/// whitespace is trimmed. A missing or empty file is an error.
///
/// The provider does not use the audience the SDK passes. The process that
/// writes the file must request the token for the audience of the client,
/// `urn:workos:client:<client_id>`.
pub fn token_file(path: impl Into<PathBuf>) -> TokenFile {
    TokenFile { path: path.into() }
}

#[async_trait]
impl IdentityTokenProvider for TokenFile {
    async fn token(&self, _audience: &str) -> Result<String, ProviderError> {
        // A small local read once per exchange; not worth tokio's `fs` feature.
        let contents = std::fs::read_to_string(&self.path).map_err(|e| {
            SourceError(format!(
                "could not read the identity token file {}: {}",
                self.path.display(),
                e.kind()
            ))
        })?;
        let token = contents.trim();
        if token.is_empty() {
            return Err(SourceError(format!(
                "the identity token file {} is empty",
                self.path.display()
            ))
            .into());
        }
        Ok(token.to_string())
    }
}

/// Reads the identity token from an environment variable. See [`token_env`].
#[derive(Debug, Clone)]
pub struct TokenEnv {
    name: String,
}

/// An [`IdentityTokenProvider`] that reads the token from the environment
/// variable `name`.
///
/// The variable is read again on every exchange. Surrounding whitespace is
/// trimmed. An unset or empty variable is an error.
///
/// The provider does not use the audience the SDK passes. The process that
/// sets the variable must request the token for the audience of the client,
/// `urn:workos:client:<client_id>`.
pub fn token_env(name: impl Into<String>) -> TokenEnv {
    TokenEnv { name: name.into() }
}

#[async_trait]
impl IdentityTokenProvider for TokenEnv {
    async fn token(&self, _audience: &str) -> Result<String, ProviderError> {
        // The same rule as `token_file`: a line break after the token is not
        // a part of the token.
        let value = std::env::var(&self.name).unwrap_or_default();
        let token = value.trim();
        if token.is_empty() {
            return Err(SourceError(format!(
                "the environment variable {} is unset or empty",
                self.name
            ))
            .into());
        }
        Ok(token.to_string())
    }
}
