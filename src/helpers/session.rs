// @oagen-ignore-file
//! Sealed sessions (H04, H05, H06, H07).
//!
//! - Seal/unseal: AES-256-GCM with a 32-byte key derived from a 64-char hex
//!   password. Nonce is prepended to ciphertext, then base64-encoded.
//! - Authenticate: verifies the signature of the access token against the
//!   client's environment JWKS, then validates expiration and identity
//!   binding. The SDK has no list of signature algorithms. The key that the
//!   JWKS publishes for the `kid` of the token decides the algorithm. The
//!   JWT library verifies the signature only with a key of the correct type.
//!   An unsigned token and a token with a MAC algorithm never verify.
//!   Offline verification does not detect revocation before token expiration.
//! - Refresh: trades the refresh token at `/user_management/authenticate`
//!   and re-seals the new session.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve};
use jsonwebtoken::{AlgorithmFamily, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::error::Error;
use crate::helpers::jwks::Jwk;
use crate::helpers::util::random_bytes;
use crate::models::{AuthenticateResponseImpersonator, User};
use crate::secret::SecretString;

/// Unsealed session cookie payload.
///
/// Tokens are wrapped in [`SecretString`] so they don't leak through the
/// default `Debug` representation. Use [`SecretString::expose`] when the raw
/// value is required (e.g. parsing JWT claims out of the access token).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    pub access_token: SecretString,
    pub refresh_token: SecretString,
    /// Cookie profile metadata. Authentication binds only `id` to the signed
    /// JWT subject; other fields (including email) are not authorization-grade.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub impersonator: Option<AuthenticateResponseImpersonator>,
}

/// Result of [`SessionManager::authenticate`].
#[derive(Debug, Clone, Default)]
pub struct SessionState {
    pub authenticated: bool,
    pub session_id: String,
    pub organization_id: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub entitlements: Vec<String>,
    /// Only `id` is bound to the verified JWT subject. Other profile fields
    /// are cookie metadata and must not be used for authorization decisions.
    pub user: Option<User>,
    /// Impersonation information from the verified JWT, never the cookie alone.
    pub impersonator: Option<AuthenticateResponseImpersonator>,
    /// `true` when the session structure is valid but the access token has
    /// expired. Callers should refresh before treating the user as
    /// unauthenticated.
    pub needs_refresh: bool,
    /// Populated on failure: e.g. `no_session_cookie_provided`,
    /// `invalid_session_cookie`, `invalid_jwt`, `session_expired`.
    pub reason: String,
}

/// Result of [`SessionManager::refresh`].
#[derive(Debug, Clone)]
pub struct SessionRefreshResult {
    pub authenticated: bool,
    pub sealed_session: String,
    pub session: Option<SessionData>,
    pub reason: String,
}

/// Optional knobs for [`SessionManager::refresh`].
#[derive(Debug, Clone, Default)]
pub struct SessionRefreshOptions {
    /// Override the organization id sent on the refresh request. By default
    /// it is extracted from the existing access-token claims.
    pub organization_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct JwtClaims {
    #[serde(default)]
    sub: String,
    #[serde(default)]
    impersonator: Option<AuthenticateResponseImpersonator>,
    #[serde(default)]
    sid: String,
    #[serde(default)]
    org_id: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    entitlements: Vec<String>,
    exp: Option<i64>,
    auth_time: Option<f64>,
    sub_profile: Option<String>,
    sub_type: Option<serde_json::Value>,
}

/// Wrapper for an existing sealed session cookie.
pub struct SessionManager<'a> {
    client: Option<&'a Client>,
    sealed: String,
    password: String,
}

impl<'a> SessionManager<'a> {
    pub fn new(
        client: Option<&'a Client>,
        sealed: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            client,
            sealed: sealed.into(),
            password: password.into(),
        }
    }

    /// Validates the session cookie. Never errors: failure modes are reported
    /// in the `reason` field of the returned [`SessionState`]. A client with a
    /// configured client ID is required for JWKS verification. Signature/key
    /// failures return `invalid_jwt`; no unverified claims are returned.
    /// This is offline verification, not a check for server-side revocation.
    pub async fn authenticate(&self) -> SessionState {
        if self.sealed.is_empty() {
            return SessionState {
                reason: "no_session_cookie_provided".to_string(),
                ..Default::default()
            };
        }
        let session = match unseal_session(&self.sealed, &self.password) {
            Ok(s) => s,
            Err(_) => {
                return SessionState {
                    reason: "invalid_session_cookie".to_string(),
                    ..Default::default()
                };
            }
        };
        if session.access_token.expose().is_empty() {
            return SessionState {
                reason: "invalid_jwt".to_string(),
                ..Default::default()
            };
        }
        let claims = match self
            .verify_access_token(session.access_token.expose())
            .await
        {
            Ok(c) => c,
            Err(_) => {
                return SessionState {
                    reason: "invalid_jwt".to_string(),
                    ..Default::default()
                };
            }
        };

        if session
            .user
            .as_ref()
            .is_some_and(|user| user.id != claims.sub)
            || session.impersonator.as_ref().is_some_and(|cookie| {
                claims.impersonator.as_ref().is_none_or(|signed| {
                    cookie.email != signed.email || cookie.reason != signed.reason
                })
            })
        {
            return SessionState {
                reason: "invalid_jwt".to_string(),
                ..Default::default()
            };
        }

        let Some(exp) = claims.exp else {
            return SessionState {
                reason: "invalid_jwt".to_string(),
                ..Default::default()
            };
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now >= exp {
            return SessionState {
                authenticated: false,
                needs_refresh: true,
                session_id: claims.sid,
                organization_id: claims.org_id,
                role: claims.role,
                permissions: claims.permissions,
                entitlements: claims.entitlements,
                user: session.user,
                impersonator: claims.impersonator,
                reason: "session_expired".to_string(),
            };
        }

        SessionState {
            authenticated: true,
            session_id: claims.sid,
            organization_id: claims.org_id,
            role: claims.role,
            permissions: claims.permissions,
            entitlements: claims.entitlements,
            user: session.user,
            impersonator: claims.impersonator,
            ..Default::default()
        }
    }

    async fn verify_access_token(&self, token: &str) -> Result<JwtClaims, Error> {
        let invalid = || Error::Jwt("access token verification failed".to_string());
        let client = self
            .client
            .filter(|c| !c.client_id().is_empty())
            .ok_or_else(invalid)?;
        let header = decode_header(token).map_err(|_| invalid())?;
        // RFC 7515 section 4.1.11: a `crit` header lists extensions that the
        // verifier must understand. The SDK understands no extension.
        if has_crit_header(token) {
            return Err(invalid());
        }
        // The SDK has no list of signature algorithms. The JWT library reads
        // the `alg` of the token, and the key that the JWKS publishes decides
        // if the token can verify. A verification key is never symmetric, so
        // a MAC algorithm of the library stops here, before the JWKS request.
        if AlgorithmFamily::Hmac.algorithms().contains(&header.alg) {
            return Err(invalid());
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty())
            .ok_or_else(invalid)?;
        let jwks = client.session_jwks();
        let mut set = jwks.fetch().await?;
        if !set.keys.iter().any(|key| key.kid.as_deref() == Some(&kid)) {
            // A new signing key may have appeared since the cached fetch. The
            // helper limits how frequently an unknown `kid` starts a refresh.
            set = jwks.refresh_if_unchanged(Some(&set)).await?;
        }
        // The key must have the `kid` of the token. The JWT library must also
        // accept the algorithm of the token for the type of the key. Thus a
        // token cannot use an EC key with an RSA algorithm, or the reverse. An
        // RSA key and an EC key can share a `kid`: each algorithm then selects
        // its own key. An entry with a different `kid` or key type, and an
        // entry that gives no verification key, have no effect.
        let mut matching = set
            .keys
            .iter()
            .filter(|key| key.kid.as_deref() == Some(&kid))
            .filter_map(|key| Some((key, verification_key(key)?)))
            .filter(|(_, decoding_key)| decoding_key.family().algorithms().contains(&header.alg));
        let (key, decoding_key) = matching.next().ok_or_else(invalid)?;
        // Two keys with the same `kid` and key type are ambiguous. The JWT
        // library does not read the `alg` and `use` members of a key. If the
        // key has an `alg` member, the token must have the same `alg`. The
        // library reads the two names, and the names are case-sensitive.
        if matching.next().is_some()
            || key
                .alg
                .as_deref()
                .is_some_and(|alg| alg.parse().ok() != Some(header.alg))
            || key.use_.as_deref().is_some_and(|usage| usage != "sig")
        {
            return Err(invalid());
        }
        if let Some(ops) = key.other.get("key_ops") {
            let ops = ops.as_array().ok_or_else(invalid)?;
            if !ops.iter().any(|op| op.as_str() == Some("verify")) {
                return Err(invalid());
            }
        }
        // The algorithm comes from the token, and the selected key decides
        // if it verifies. The JWT library accepts an ECDSA signature only in
        // the JWS form: `r || s`, with the exact size for the curve.
        let mut validation = Validation::new(header.alg);
        validation.set_required_spec_claims(&["exp", "sub"]);
        // Expiration is checked only after signature verification so a genuinely
        // expired token can signal refresh. Preserve strict, zero-leeway expiry.
        validation.validate_exp = false;
        validation.leeway = 0;
        validation.validate_nbf = true;
        // WorkOS environment selection is via the client-specific JWKS, not aud.
        validation.validate_aud = false;
        let claims = decode::<JwtClaims>(token, &decoding_key, &validation)
            .map_err(|_| invalid())?
            .claims;
        if claims.sub.is_empty() {
            return Err(invalid());
        }
        // Other token types signed by the same environment key (agent and
        // widget tokens) must not authenticate a session cookie.
        if claims.sid.is_empty()
            || claims.auth_time.is_none()
            || claims.sub_profile.as_deref().is_some_and(|p| p != "user")
            || claims.sub_type.is_some()
        {
            return Err(invalid());
        }
        Ok(claims)
    }

    /// Refreshes the session by exchanging the refresh token. Re-seals the
    /// new session and returns it.
    ///
    /// The request sends the API key as the client secret, or an empty secret
    /// when the client has no API key. A client built with
    /// [`crate::ClientBuilder::credentials`] gets an [`Error::Builder`] and
    /// nothing is sent.
    pub async fn refresh(
        &self,
        opts: SessionRefreshOptions,
    ) -> Result<SessionRefreshResult, Error> {
        if self.sealed.is_empty() {
            return Ok(SessionRefreshResult {
                authenticated: false,
                sealed_session: String::new(),
                session: None,
                reason: "no_session_cookie_provided".to_string(),
            });
        }
        let session = match unseal_session(&self.sealed, &self.password) {
            Ok(s) => s,
            Err(_) => {
                return Ok(SessionRefreshResult {
                    authenticated: false,
                    sealed_session: String::new(),
                    session: None,
                    reason: "invalid_session_cookie".to_string(),
                });
            }
        };
        if session.refresh_token.expose().is_empty() {
            return Ok(SessionRefreshResult {
                authenticated: false,
                sealed_session: String::new(),
                session: None,
                reason: "no_refresh_token".to_string(),
            });
        }
        let client = self
            .client
            .ok_or_else(|| Error::Builder("client is required for session refresh".to_string()))?;
        let client_secret = client.client_secret("refresh")?;

        let org_id = opts.organization_id.or_else(|| {
            parse_jwt_payload(session.access_token.expose())
                .ok()
                .and_then(|c| (!c.org_id.is_empty()).then_some(c.org_id))
        });

        let body = serde_json::json!({
            "grant_type": "refresh_token",
            "client_id": client.client_id(),
            "client_secret": client_secret.unwrap_or_default(),
            "refresh_token": session.refresh_token,
            "organization_id": org_id,
        });

        let auth: crate::models::AuthenticateResponse = match client
            .request_json(http::Method::POST, "/user_management/authenticate", &body)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let reason = match e.api() {
                    Some(api)
                        if api.status == 401 && api.code.as_deref() == Some("invalid_grant") =>
                    {
                        "refresh_token_revoked"
                    }
                    _ => "refresh_failed",
                };
                return Ok(SessionRefreshResult {
                    authenticated: false,
                    sealed_session: String::new(),
                    session: None,
                    reason: reason.to_string(),
                });
            }
        };

        let new_session = SessionData {
            access_token: auth.access_token,
            refresh_token: auth.refresh_token,
            user: Some(auth.user),
            impersonator: auth.impersonator,
        };
        let sealed = seal_session(&new_session, &self.password)?;
        Ok(SessionRefreshResult {
            authenticated: true,
            sealed_session: sealed,
            session: Some(new_session),
            reason: String::new(),
        })
    }

    /// Builds a logout redirect URL using the session's claimed `sid`.
    pub async fn logout_url(&self, return_to: Option<&str>) -> Result<String, Error> {
        let state = self.authenticate().await;
        if (!state.authenticated && !state.needs_refresh) || state.session_id.is_empty() {
            return Err(Error::Session(
                "session is not authenticated or has no session ID".to_string(),
            ));
        }
        let base = self
            .client
            .map(|c| c.base_url().to_string())
            .unwrap_or_else(|| crate::client::DEFAULT_BASE_URL.to_string());
        let mut url = url::Url::parse(&format!("{base}/user_management/sessions/logout"))
            .map_err(|e| Error::Builder(format!("invalid base URL: {e}")))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("session_id", &state.session_id);
            if let Some(rt) = return_to
                && !rt.is_empty()
            {
                q.append_pair("return_to", rt);
            }
        }
        Ok(url.into())
    }
}

/// Returns `false` only when the protected header of `token` is a JSON object
/// that has no `crit` member.
fn has_crit_header(token: &str) -> bool {
    let header = token.split('.').next().unwrap_or_default();
    URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|json| {
            serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&json).ok()
        })
        .is_none_or(|header| header.contains_key("crit"))
}

/// Builds the verification key from one JWKS entry. The JWT library reads the
/// key type, the curve and the key material of the entry. An entry that the
/// library cannot read gives `None`. The library does not make the checks
/// below, so an entry that fails one of them also gives `None`.
fn verification_key(key: &Jwk) -> Option<DecodingKey> {
    let algorithm: AlgorithmParameters =
        serde_json::from_value(serde_json::to_value(key).ok()?).ok()?;
    // RFC 7518 section 6.2.1 and RFC 8037 section 2: a coordinate has the
    // full size of the curve that `crv` names. The size binds the curve name
    // to the key. The library verifies an algorithm only with a key of the
    // size of its curve.
    let full_size = |coordinate: &str, curve: &EllipticCurve| {
        let len = match curve {
            EllipticCurve::P256 | EllipticCurve::Ed25519 => 32,
            EllipticCurve::P384 => 48,
            EllipticCurve::P521 => 66,
            _ => return false,
        };
        URL_SAFE_NO_PAD
            .decode(coordinate)
            .is_ok_and(|bytes| bytes.len() == len)
    };
    // The curve must also be a curve of the key type. A key type with no
    // curve has no check here.
    let curve_fits = match &algorithm {
        AlgorithmParameters::EllipticCurve(ec) => {
            ec.curve != EllipticCurve::Ed25519
                && full_size(&ec.x, &ec.curve)
                && full_size(&ec.y, &ec.curve)
        }
        AlgorithmParameters::OctetKeyPair(okp) => {
            okp.curve == EllipticCurve::Ed25519 && full_size(&okp.x, &okp.curve)
        }
        _ => true,
    };
    let jwk = jsonwebtoken::jwk::Jwk {
        common: Default::default(),
        algorithm,
    };
    let decoding_key = DecodingKey::from_jwk(&jwk).ok()?;
    // A symmetric key is never a verification key. The library gives an
    // `oct` entry the family of its MAC algorithms.
    (curve_fits && decoding_key.family() != AlgorithmFamily::Hmac).then_some(decoding_key)
}

/// Convenience: unseal + authenticate without constructing a manager.
pub async fn authenticate_session(client: &Client, sealed: &str, password: &str) -> SessionState {
    client.session(sealed, password).authenticate().await
}

/// Seal an arbitrary serializable value.
pub fn seal<T: Serialize>(data: &T, password: &str) -> Result<String, Error> {
    let plaintext = serde_json::to_vec(data).map_err(Error::from)?;
    seal_bytes(&plaintext, password)
}

/// Unseal into an arbitrary deserializable value.
pub fn unseal<T: for<'de> Deserialize<'de>>(sealed: &str, password: &str) -> Result<T, Error> {
    let bytes = unseal_bytes(sealed, password)?;
    serde_json::from_slice(&bytes).map_err(Error::from)
}

/// Seal a [`SessionData`] for use as a session cookie.
pub fn seal_session(data: &SessionData, password: &str) -> Result<String, Error> {
    seal(data, password)
}

/// Unseal into a [`SessionData`].
pub fn unseal_session(sealed: &str, password: &str) -> Result<SessionData, Error> {
    unseal(sealed, password)
}

/// Build a sealed session from raw token + user fields.
pub fn seal_session_from_auth_response(
    access_token: impl Into<SecretString>,
    refresh_token: impl Into<SecretString>,
    user: Option<User>,
    impersonator: Option<AuthenticateResponseImpersonator>,
    password: &str,
) -> Result<String, Error> {
    let session = SessionData {
        access_token: access_token.into(),
        refresh_token: refresh_token.into(),
        user,
        impersonator,
    };
    seal_session(&session, password)
}

fn seal_bytes(plaintext: &[u8], password: &str) -> Result<String, Error> {
    let key = aead_key(&derive_key(password)?)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    random_bytes(&mut nonce_bytes)?;
    // `in_out` becomes ciphertext || 16-byte tag; the nonce is prepended below.
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::empty(),
        &mut in_out,
    )
    .map_err(|_| Error::Session("encrypt failed".to_string()))?;
    let mut buf = Vec::with_capacity(NONCE_LEN + in_out.len());
    buf.extend_from_slice(&nonce_bytes);
    buf.extend_from_slice(&in_out);
    Ok(B64_STANDARD.encode(buf))
}

fn unseal_bytes(sealed: &str, password: &str) -> Result<Vec<u8>, Error> {
    let raw = B64_STANDARD
        .decode(sealed)
        .map_err(|e| Error::Session(format!("base64 decode: {e}")))?;
    if raw.len() < NONCE_LEN {
        return Err(Error::Session("sealed data too short".to_string()));
    }
    let key = aead_key(&derive_key(password)?)?;
    let (nonce_bytes, ciphertext) = raw.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
        .map_err(|_| Error::Session("invalid nonce".to_string()))?;
    // Decrypt in place, then drop the trailing tag so the buffer is the
    // plaintext itself (no second copy).
    let mut in_out = ciphertext.to_vec();
    let plaintext_len = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| Error::Session("decrypt failed".to_string()))?
        .len();
    in_out.truncate(plaintext_len);
    Ok(in_out)
}

fn aead_key(raw_key: &[u8]) -> Result<LessSafeKey, Error> {
    UnboundKey::new(&AES_256_GCM, raw_key)
        .map(LessSafeKey::new)
        .map_err(|_| Error::Session("init AES-GCM: key must be 32 bytes".to_string()))
}

fn derive_key(password: &str) -> Result<[u8; 32], Error> {
    if password.len() != 64 {
        return Err(Error::Session(format!(
            "cookie password must be a 64-character hex string (32 bytes); got length {}",
            password.len()
        )));
    }
    let bytes = hex::decode(password)
        .map_err(|e| Error::Session(format!("cookie password must be valid hex: {e}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// Unverified organization hint for refresh only. The WorkOS refresh endpoint
// authorizes the exchange; never use these claims to authenticate a session.
fn parse_jwt_payload(token: &str) -> Result<JwtClaims, Error> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Jwt(format!(
            "invalid JWT format: expected 3 parts, got {}",
            parts.len()
        )));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| Error::Jwt(format!("decode payload: {e}")))?;
    serde_json::from_slice(&decoded).map_err(|e| Error::Jwt(format!("parse claims: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pwd() -> &'static str {
        // 64 hex chars = 32 bytes.
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }

    #[test]
    fn seal_and_unseal_value() {
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
        struct Foo {
            a: i32,
            b: String,
        }
        let v = Foo {
            a: 7,
            b: "hi".into(),
        };
        let sealed = seal(&v, pwd()).unwrap();
        let back: Foo = unseal(&sealed, pwd()).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn unseal_rejects_wrong_password() {
        let sealed = seal(&"hi", pwd()).unwrap();
        let bad = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(unseal::<String>(&sealed, bad).is_err());
    }

    #[test]
    fn derive_key_rejects_short_password() {
        assert!(derive_key("short").is_err());
    }

    /// Sealed by the previous `aes-gcm` implementation; must still unseal so
    /// cookies issued before the aws-lc-rs switch keep working.
    #[test]
    fn unseals_cookie_sealed_by_previous_implementation() {
        let sealed = "ms90j8PXlOvPsTVmy5wo9CYORhGStOYteDBgDFe4/Opv3NEZWUACvlBE";
        let back: String = unseal(sealed, pwd()).unwrap();
        assert_eq!(back, "compat-check");

        let sealed = "wAR4QhPUo3v2n7hGlDGSyMHGYuRzavYm74i9bHLuyaISPeMBWg6ZSbPDsRI3n2S0kSfpi2QaKlq0x0IxzHwdjzkzwxeOh2XmPW8=";
        let session = unseal_session(sealed, pwd()).unwrap();
        assert_eq!(session.access_token.expose(), "at_1");
        assert_eq!(session.refresh_token.expose(), "rt_1");
        assert!(session.user.is_none());
        assert!(session.impersonator.is_none());
    }

    #[tokio::test]
    async fn authenticate_no_cookie() {
        let s = SessionManager::new(None, "", pwd()).authenticate().await;
        assert!(!s.authenticated);
        assert_eq!(s.reason, "no_session_cookie_provided");
    }

    #[tokio::test]
    async fn authenticate_invalid_cookie() {
        let s = SessionManager::new(None, "not-base64@@@", pwd())
            .authenticate()
            .await;
        assert!(!s.authenticated);
        assert_eq!(s.reason, "invalid_session_cookie");
    }

    #[test]
    fn parse_jwt_payload_basic() {
        // header.payload.sig — payload encodes {"sid":"sess_1","exp":9999999999}.
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sid":"sess_1","exp":9999999999}"#);
        let token = format!("h.{payload}.s");
        let claims = parse_jwt_payload(&token).unwrap();
        assert_eq!(claims.sid, "sess_1");
        assert_eq!(claims.exp, Some(9_999_999_999));
    }

    #[tokio::test]
    async fn authenticate_without_client_fails_closed() {
        let payload =
            URL_SAFE_NO_PAD.encode(br#"{"sub":"user_1","sid":"sess_1","exp":9999999999}"#);
        let session = SessionData {
            access_token: format!("h.{payload}.s").into(),
            refresh_token: "r".into(),
            user: None,
            impersonator: None,
        };
        let sealed = seal_session(&session, pwd()).unwrap();
        let state = SessionManager::new(None, sealed, pwd())
            .authenticate()
            .await;
        assert!(!state.authenticated);
        assert!(!state.needs_refresh);
        assert_eq!(state.reason, "invalid_jwt");
    }

    #[test]
    fn symmetric_key_is_never_a_verification_key() {
        let entry = serde_json::json!({"kty":"oct", "kid":"k", "k":"c2VjcmV0"});
        // The JWT library reads an `oct` entry as a MAC key.
        let library_jwk = serde_json::from_value(entry.clone()).unwrap();
        let library_key = DecodingKey::from_jwk(&library_jwk).unwrap();
        assert_eq!(library_key.family(), AlgorithmFamily::Hmac);
        assert!(verification_key(&serde_json::from_value(entry).unwrap()).is_none());

        // An asymmetric public key gives a verification key of its type.
        let entry = serde_json::json!({"kty":"RSA", "kid":"k", "n":"AQAB", "e":"AQAB"});
        let key = verification_key(&serde_json::from_value(entry).unwrap()).unwrap();
        assert_eq!(key.family(), AlgorithmFamily::Rsa);
    }
}
