// @oagen-ignore-file
//! Regression coverage for VULN-1238. All signing keys are test-only fixtures.
//! The RSA keys of 2048 bits come from a fixture file. Each test run generates
//! its EC keys, its Ed25519 keys and its RSA keys of 3072 and 4096 bits.
// Test fixture helpers intentionally panic on invalid setup.
#![allow(clippy::unwrap_used)]

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
        ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair,
        KeyPair, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents,
    },
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};
use workos::helpers::session::authenticate_session;
use workos::{
    Client,
    helpers::{SessionData, SessionState, seal_session},
    models::User,
};

const PASSWORD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn keys() -> Value {
    serde_json::from_str(include_str!("fixtures/session_jwt_keys.json")).unwrap()
}

fn claims() -> Value {
    json!({"sub":"user_1", "sid":"sess_1", "org_id":"org_1", "role":"admin",
        "permissions":["read"], "entitlements":["enterprise"], "exp":9999999999u64,
        "auth_time":1700000000u64})
}

fn token(claims: &Value, signer: &str, kid: Option<&str>) -> String {
    let private = STANDARD
        .decode(keys()[signer]["private_der"].as_str().unwrap())
        .unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(str::to_string);
    encode(&header, claims, &EncodingKey::from_rsa_der(&private)).unwrap()
}

fn user(id: &str) -> User {
    serde_json::from_value(json!({"object":"user", "id":id, "email":"user@example.com",
        "email_verified":true, "created_at":"", "updated_at":""}))
    .unwrap()
}

fn session(token: String) -> SessionData {
    SessionData {
        access_token: token.into(),
        refresh_token: "refresh".into(),
        user: Some(user("user_1")),
        impersonator: None,
    }
}

async fn setup() -> (MockServer, Client) {
    let server = MockServer::start().await;
    let client = Client::builder()
        .api_key("sk_test")
        .client_id("client_test")
        .base_url(server.uri())
        .build();
    (server, client)
}

async fn serve_keys(server: &MockServer, jwks: Value, requests: u64) {
    Mock::given(method("GET"))
        .and(path("/sso/jwks/client_test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
        .expect(requests)
        .mount(server)
        .await;
}

async fn authenticate(client: &Client, session: &SessionData) -> SessionState {
    let sealed = seal_session(session, PASSWORD).unwrap();
    authenticate_session(client, &sealed, PASSWORD).await
}

fn assert_rejected(state: SessionState) {
    assert!(!state.authenticated);
    assert!(!state.needs_refresh);
    assert_eq!(state.reason, "invalid_jwt");
    assert!(state.session_id.is_empty());
    assert!(state.organization_id.is_empty());
    assert!(state.role.is_empty());
    assert!(state.permissions.is_empty());
    assert!(state.entitlements.is_empty());
    assert!(state.user.is_none());
    assert!(state.impersonator.is_none());
}

fn assert_authenticated(state: SessionState) {
    assert!(state.authenticated, "reason: {}", state.reason);
    assert!(state.reason.is_empty());
    assert_eq!(state.user.unwrap().id, "user_1");
    assert_eq!(state.session_id, "sess_1");
    assert_eq!(state.organization_id, "org_1");
    assert_eq!(state.role, "admin");
    assert_eq!(state.permissions, ["read"]);
    assert_eq!(state.entitlements, ["enterprise"]);
}

/// An ECDSA key pair that one test run generates.
struct EcKey {
    pair: EcdsaKeyPair,
    crv: &'static str,
}

impl EcKey {
    fn generate(algorithm: &'static EcdsaSigningAlgorithm, crv: &'static str) -> Self {
        Self {
            pair: EcdsaKeyPair::generate(algorithm).unwrap(),
            crv,
        }
    }

    fn p256() -> Self {
        Self::generate(&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256")
    }

    fn p384() -> Self {
        Self::generate(&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384")
    }

    fn p521() -> Self {
        Self::generate(&ECDSA_P521_SHA512_FIXED_SIGNING, "P-521")
    }

    /// The uncompressed public point: `0x04 || x || y`.
    fn point(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The public JWK with only the required members and a `kid`.
    fn jwk(&self, kid: &str) -> Value {
        let (x, y) = self.point()[1..].split_at(self.point().len() / 2);
        json!({"kty":"EC", "crv":self.crv, "kid":kid,
            "x":URL_SAFE_NO_PAD.encode(x), "y":URL_SAFE_NO_PAD.encode(y)})
    }

    /// Signs in the JWS form: `r || s`.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.pair
            .sign(&SystemRandom::new(), message)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

fn rsa_private_der(signer: &str) -> Vec<u8> {
    STANDARD
        .decode(keys()[signer]["private_der"].as_str().unwrap())
        .unwrap()
}

/// A token that the fixture RSA key `signer` signs with `algorithm`.
fn rsa_token(algorithm: Algorithm, claims: &Value, signer: &str, kid: &str) -> String {
    let mut header = Header::new(algorithm);
    header.kid = Some(kid.to_string());
    let key = EncodingKey::from_rsa_der(&rsa_private_der(signer));
    encode(&header, claims, &key).unwrap()
}

/// A raw RS256 signature from the fixture RSA key `signer`.
fn rsa_sign(signer: &str, message: &[u8]) -> Vec<u8> {
    let key = EncodingKey::from_rsa_der(&rsa_private_der(signer));
    let signature = jsonwebtoken::crypto::sign(message, &key, Algorithm::RS256).unwrap();
    URL_SAFE_NO_PAD.decode(signature).unwrap()
}

fn segment(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

/// Builds a compact JWS with the protected header `header`. `sign` gets the
/// signing input and gives the raw signature bytes, so a test can make a token
/// that no library makes.
fn jws_with_header(header: &Value, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let message = format!("{}.{}", segment(header), segment(claims));
    let signature = URL_SAFE_NO_PAD.encode(sign(message.as_bytes()));
    format!("{message}.{signature}")
}

/// Builds a compact JWS with the usual header members: `alg`, `typ` and `kid`.
fn jws(alg: &str, kid: &str, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    jws_with_header(&json!({"alg":alg, "typ":"JWT", "kid":kid}), claims, sign)
}

fn es256_token(claims: &Value, key: &EcKey, kid: &str) -> String {
    jws("ES256", kid, claims, |message| key.sign(message))
}

fn es384_token(claims: &Value, key: &EcKey, kid: &str) -> String {
    jws("ES384", kid, claims, |message| key.sign(message))
}

fn eddsa_token(claims: &Value, key: &Ed25519KeyPair, kid: &str) -> String {
    jws("EdDSA", kid, claims, |message| {
        key.sign(message).as_ref().to_vec()
    })
}

/// A token with the MAC `algorithm` and the MAC key `secret`.
fn mac_token(algorithm: Algorithm, claims: &Value, secret: &[u8], kid: &str) -> String {
    let mut header = Header::new(algorithm);
    header.kid = Some(kid.to_string());
    encode(&header, claims, &EncodingKey::from_secret(secret)).unwrap()
}

/// An RSA key pair that one test run generates.
struct RsaKey(RsaKeyPair);

impl RsaKey {
    fn generate(size: KeySize) -> Self {
        Self(RsaKeyPair::generate(size).unwrap())
    }

    /// The public JWK with only the required members and a `kid`.
    fn jwk(&self, kid: &str) -> Value {
        let public = RsaPublicKeyComponents::<Vec<u8>>::from(self.0.public_key());
        json!({"kty":"RSA", "kid":kid,
            "n":URL_SAFE_NO_PAD.encode(public.n), "e":URL_SAFE_NO_PAD.encode(public.e)})
    }

    /// A raw RS256 signature.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut signature,
            )
            .unwrap();
        signature
    }
}

/// Replaces the signature of `token` with `change(signature)`.
fn with_signature(token: &str, change: impl FnOnce(Vec<u8>) -> Vec<u8>) -> String {
    let (message, signature) = token.rsplit_once('.').unwrap();
    let signature = change(URL_SAFE_NO_PAD.decode(signature).unwrap());
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// Converts an `r || s` signature to the ASN.1 DER form, which JWS does not use.
fn der_signature(raw: &[u8]) -> Vec<u8> {
    fn integer(bytes: &[u8]) -> Vec<u8> {
        let mut value: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
        if value.first().is_none_or(|b| b & 0x80 != 0) {
            value.insert(0, 0);
        }
        [vec![0x02, value.len() as u8], value].concat()
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let body = [integer(r), integer(s)].concat();
    [vec![0x30, body.len() as u8], body].concat()
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
    .into_bytes()
}

/// The fixture RSA key with all the members of a WorkOS JWKS key. The
/// certificate values are not real.
fn rsa_jwk_with_all_members() -> Value {
    let mut jwk = keys()["trusted"]["jwk"].clone();
    jwk["x5c"] = json!(["dGVzdCBvbmx5"]);
    jwk["x5t#S256"] = json!("dGVzdCBvbmx5");
    jwk
}

/// The fixture RSA key with only the required members and a `kid`.
fn rsa_jwk_with_required_members() -> Value {
    let jwk = &keys()["trusted"]["jwk"];
    json!({"kty":"RSA", "kid":"trusted", "n":jwk["n"], "e":jwk["e"]})
}

fn okp_jwk(key: &Ed25519KeyPair, kid: &str) -> Value {
    json!({"kty":"OKP", "crv":"Ed25519", "kid":kid, "alg":"EdDSA", "use":"sig",
        "x":URL_SAFE_NO_PAD.encode(key.public_key().as_ref())})
}

/// The public JWK of an Ed25519 key with only the required members and a `kid`.
fn okp_jwk_with_required_members(key: &Ed25519KeyPair, kid: &str) -> Value {
    json!({"kty":"OKP", "crv":"Ed25519", "kid":kid,
        "x":URL_SAFE_NO_PAD.encode(key.public_key().as_ref())})
}

/// Entries that the SDK cannot use. No entry has the `kid` of a usable key.
/// The JWT library reads the P-521 key, but it has no algorithm for that curve.
fn unusable_entries() -> Vec<Value> {
    vec![
        json!({"kty":"OKP", "crv":"Ed448", "kid":"okp-other-curve", "alg":"EdDSA", "use":"sig",
            "x":URL_SAFE_NO_PAD.encode([0x5a; 57])}),
        json!({"kty":"AKP", "kid":"akp", "alg":"ML-DSA-44", "use":"sig",
            "pub":URL_SAFE_NO_PAD.encode([0x5a; 1312])}),
        json!({"kty":"FUTURE", "kid":"future", "alg":"FUTURE-1", "params":{"levels":[1, 2, 3]}}),
        json!({"kty":"oct", "kid":"oct", "k":"c2VjcmV0"}),
        EcKey::p521().jwk("p521"),
        json!({"kty":"EC", "crv":"secp256k1", "kid":"other-curve", "x":"AA", "y":"AA"}),
        json!({"kty":"EC", "crv":"P-256", "kid":"ec-without-point"}),
        json!({"kty":"RSA", "kid":"rsa-malformed", "n":17, "e":["AQAB"], "x5c":"not-a-list"}),
        json!({"kty":"RSA", "n":"AA", "e":"AQAB"}),
        json!({"kty":"RSA", "kid":7, "n":"AA", "e":"AQAB"}),
        json!({"kty":["EC"], "kid":"kty-is-a-list"}),
        json!({"kty":"EC", "kid":"alg-is-a-number", "alg":256}),
        json!({"kty":"RSA", "kid":"use-is-an-object", "use":{}}),
        json!("text"),
        json!(42),
        json!(null),
        json!(true),
        json!([{"kid":"trusted"}]),
        json!({}),
    ]
}

#[tokio::test]
async fn valid_signed_session_and_matching_user_authenticate_and_cache_across_client_clones() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let data = session(token(&claims(), "trusted", Some("trusted")));
    for client in [client.clone(), client.clone()] {
        let state = authenticate(&client, &data).await;
        assert!(state.authenticated);
        assert_eq!(state.user.unwrap().id, "user_1");
        assert_eq!(state.session_id, "sess_1");
        assert_eq!(state.organization_id, "org_1");
        assert_eq!(state.role, "admin");
        assert_eq!(state.permissions, ["read"]);
        assert_eq!(state.entitlements, ["enterprise"]);
        assert!(state.impersonator.is_none());
    }
}

#[tokio::test]
async fn captured_valid_jwt_with_mismatched_cookie_user_is_rejected() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let mut data = session(token(&claims(), "trusted", Some("trusted")));
    data.user = Some(user("user_victim"));
    assert_rejected(authenticate(&client, &data).await);
}

#[tokio::test]
async fn forged_cookie_impersonator_without_signed_claim_is_rejected() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let mut data = session(token(&claims(), "trusted", Some("trusted")));
    data.impersonator =
        Some(serde_json::from_value(json!({"email":"attacker@example.com"})).unwrap());
    assert_rejected(authenticate(&client, &data).await);
}

#[tokio::test]
async fn signed_impersonator_is_authoritative_with_matching_or_absent_cookie_claim() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let mut claims = claims();
    claims["impersonator"] = json!({"email":"admin@example.com", "reason":"support"});
    let mut data = session(token(&claims, "trusted", Some("trusted")));
    for cookie in [
        None,
        Some(serde_json::from_value(claims["impersonator"].clone()).unwrap()),
    ] {
        data.impersonator = cookie;
        let state = authenticate(&client, &data).await;
        assert!(state.authenticated);
        assert_eq!(state.user.unwrap().id, "user_1");
        let impersonator = state.impersonator.unwrap();
        assert_eq!(impersonator.email, "admin@example.com");
        assert_eq!(impersonator.reason.as_deref(), Some("support"));
    }
}

#[tokio::test]
async fn mismatched_cookie_impersonator_email_or_reason_is_rejected() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let mut claims = claims();
    claims["impersonator"] = json!({"email":"admin@example.com", "reason":"support"});
    let mut data = session(token(&claims, "trusted", Some("trusted")));
    for cookie in [
        json!({"email":"attacker@example.com", "reason":"support"}),
        json!({"email":"admin@example.com", "reason":"forged"}),
    ] {
        data.impersonator = Some(serde_json::from_value(cookie).unwrap());
        assert_rejected(authenticate(&client, &data).await);
    }
}

#[tokio::test]
async fn only_verified_expired_tokens_signal_refresh_and_logout_uses_verified_sid() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let mut claims = claims();
    claims["exp"] = json!(1);
    let data = session(token(&claims, "trusted", Some("trusted")));
    let state = authenticate(&client, &data).await;
    assert!(!state.authenticated);
    assert!(state.needs_refresh);
    assert_eq!(state.reason, "session_expired");
    let sealed = seal_session(&data, PASSWORD).unwrap();
    assert!(
        client
            .session(sealed, PASSWORD)
            .logout_url(None)
            .await
            .unwrap()
            .contains("session_id=sess_1")
    );
    let data = session(token(&claims, "attacker", Some("trusted")));
    assert_rejected(authenticate(&client, &data).await);
    let sealed = seal_session(&data, PASSWORD).unwrap();
    assert!(
        client
            .session(sealed, PASSWORD)
            .logout_url(None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn forged_malformed_unsigned_and_wrong_algorithm_tokens_fail_closed() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let signed = token(&claims(), "trusted", Some("trusted"));
    let parts: Vec<_> = signed.split('.').collect();
    let mut forged = claims();
    forged["sub"] = json!("victim");
    forged["permissions"] = json!(["*"]);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
    let tampered = format!("{}.{payload}.{}", parts[0], parts[2]);
    let none = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"trusted"}"#);
    let hmac = encode(
        &Header::new(Algorithm::HS256),
        &claims(),
        &EncodingKey::from_secret(b"cookie-password"),
    )
    .unwrap();
    for jwt in [
        "".into(),
        "garbage".into(),
        format!("h.{payload}.s"),
        format!("{none}.{payload}."),
        hmac,
        tampered,
        token(&claims(), "attacker", Some("trusted")),
        token(&claims(), "trusted", None),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn missing_or_invalid_exp_subject_and_future_nbf_are_rejected() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    for (field, value) in [
        ("exp", None),
        ("exp", Some(json!("not-a-time"))),
        ("sub", None),
        ("sub", Some(json!(""))),
        ("nbf", Some(json!(9999999999u64))),
    ] {
        let mut claims = claims();
        match value {
            Some(value) => {
                claims[field] = value;
            }
            None => {
                claims.as_object_mut().unwrap().remove(field);
            }
        }
        assert_rejected(
            authenticate(
                &client,
                &session(token(&claims, "trusted", Some("trusted"))),
            )
            .await,
        );
    }
}

#[tokio::test]
async fn tokens_without_user_access_token_claims_are_rejected() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    for (field, value) in [
        ("sub_profile", Some(json!("ai_agent"))),
        ("sub_type", Some(json!("authkit"))),
        ("auth_time", None),
        ("auth_time", Some(json!("1700000000"))),
        ("sid", None),
        ("sid", Some(json!(123))),
    ] {
        let mut claims = claims();
        match value {
            Some(value) => {
                claims[field] = value;
            }
            None => {
                claims.as_object_mut().unwrap().remove(field);
            }
        }
        assert_rejected(
            authenticate(
                &client,
                &session(token(&claims, "trusted", Some("trusted"))),
            )
            .await,
        );
    }
    let mut claims = claims();
    claims["sub_profile"] = json!("user");
    let state = authenticate(
        &client,
        &session(token(&claims, "trusted", Some("trusted"))),
    )
    .await;
    assert!(state.authenticated);
}

#[tokio::test]
async fn unknown_kid_refreshes_once_and_rejects_if_still_missing() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 2).await;
    assert_rejected(
        authenticate(
            &client,
            &session(token(&claims(), "attacker", Some("unknown"))),
        )
        .await,
    );
}

#[tokio::test]
async fn rotated_key_is_loaded_after_cache_miss() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    assert!(
        authenticate(
            &client,
            &session(token(&claims(), "trusted", Some("trusted")))
        )
        .await
        .authenticated
    );
    server.reset().await;
    serve_keys(&server, json!({"keys":[keys()["attacker"]["jwk"]]}), 1).await;
    assert!(
        authenticate(
            &client,
            &session(token(&claims(), "attacker", Some("attacker")))
        )
        .await
        .authenticated
    );
}

#[tokio::test]
async fn failed_unknown_kid_refresh_preserves_cached_keys_and_allows_later_rotation() {
    for response in [
        ResponseTemplate::new(503),
        ResponseTemplate::new(200).set_body_string("not json"),
    ] {
        let (server, client) = setup().await;
        let valid = session(token(&claims(), "trusted", Some("trusted")));
        let rotated = session(token(&claims(), "attacker", Some("attacker")));
        serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
        assert!(authenticate(&client, &valid).await.authenticated);
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/sso/jwks/client_test"))
            .respond_with(response.set_delay(std::time::Duration::from_millis(50)))
            .expect(1)
            .mount(&server)
            .await;

        let clients = [client.clone(), client.clone(), client.clone()];
        let states = futures_util::future::join_all(
            clients.iter().map(|client| authenticate(client, &rotated)),
        )
        .await;
        for state in states {
            assert_rejected(state);
        }
        // Even while the endpoint is broken, the shared cached key still works.
        assert!(authenticate(&client.clone(), &valid).await.authenticated);
        server.reset().await;
        serve_keys(&server, json!({"keys":[keys()["attacker"]["jwk"]]}), 1).await;
        assert!(authenticate(&client, &rotated).await.authenticated);
    }
}

#[tokio::test]
async fn concurrent_rotated_sessions_share_one_refresh_across_client_clones() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let valid = session(token(&claims(), "trusted", Some("trusted")));
    assert!(authenticate(&client, &valid).await.authenticated);
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/sso/jwks/client_test"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"keys":[keys()["attacker"]["jwk"]]}))
                .set_delay(std::time::Duration::from_millis(50)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let rotated = session(token(&claims(), "attacker", Some("attacker")));
    let clients = [client.clone(), client.clone(), client.clone()];
    let states =
        futures_util::future::join_all(clients.iter().map(|client| authenticate(client, &rotated)))
            .await;
    assert!(states.iter().all(|state| state.authenticated));
}

#[tokio::test]
async fn unavailable_malformed_or_incompatible_jwks_fail_closed() {
    for response in [
        ResponseTemplate::new(503),
        ResponseTemplate::new(200).set_body_string("not json"),
        ResponseTemplate::new(200)
            .set_body_json(json!({"keys":[{"kid":"trusted","kty":"RSA","n":"bad","e":"bad"}]})),
        ResponseTemplate::new(200)
            .set_body_json(json!({"keys":[{"kid":"trusted","kty":"oct","k":"c2VjcmV0"}]})),
    ] {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .respond_with(response)
            .mount(&server)
            .await;
        assert_rejected(
            authenticate(
                &client,
                &session(token(&claims(), "trusted", Some("trusted"))),
            )
            .await,
        );
    }
}

#[tokio::test]
async fn missing_client_id_fails_closed_without_fetching_jwks() {
    let server = MockServer::start().await;
    let client = Client::builder().base_url(server.uri()).build();
    assert_rejected(
        authenticate(
            &client,
            &session(token(&claims(), "trusted", Some("trusted"))),
        )
        .await,
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn token_with_an_empty_kid_or_no_kid_is_rejected() {
    let (server, client) = setup().await;
    // The key set has the key of the signer three times: with an empty
    // `kid`, with no `kid`, and with the usual `kid`.
    let mut empty_kid = rsa_jwk_with_required_members();
    empty_kid["kid"] = json!("");
    let mut no_kid = rsa_jwk_with_required_members();
    no_kid.as_object_mut().unwrap().remove("kid");
    let jwks = json!({"keys":[empty_kid, no_kid, rsa_jwk_with_required_members()]});
    serve_keys(&server, jwks, 1).await;
    let rs256 = session(token(&claims(), "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    for kid in [Some(""), None] {
        let rs256 = session(token(&claims(), "trusted", kid));
        assert_rejected(authenticate(&client, &rs256).await);
    }
}

#[tokio::test]
async fn ambiguous_or_non_signing_keys_are_rejected() {
    for (field, value) in [
        ("alg", json!("HS256")),
        ("use", json!("enc")),
        ("key_ops", json!(["encrypt"])),
        ("key_ops", json!("verify")),
        ("duplicate", json!(true)),
    ] {
        let (server, client) = setup().await;
        let mut key = keys()["trusted"]["jwk"].clone();
        let jwks = if field == "duplicate" {
            json!({"keys":[key.clone(), key]})
        } else {
            key[field] = value;
            json!({"keys":[key]})
        };
        serve_keys(&server, jwks, 1).await;
        assert_rejected(
            authenticate(
                &client,
                &session(token(&claims(), "trusted", Some("trusted"))),
            )
            .await,
        );
    }
}

#[tokio::test]
async fn jwks_cache_expires_at_configured_ttl() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 2).await;
    let helper = client.jwks().with_ttl(std::time::Duration::ZERO);
    helper.fetch().await.unwrap();
    helper.fetch().await.unwrap();
}

#[tokio::test]
async fn es256_session_authenticates_and_keeps_the_claim_checks() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    serve_keys(&server, json!({"keys":[ec.jwk("ec")]}), 1).await;
    let data = session(es256_token(&claims(), &ec, "ec"));
    for client in [client.clone(), client.clone()] {
        assert_authenticated(authenticate(&client, &data).await);
    }

    // An expired ES256 token signals a refresh, as an expired RS256 token does.
    let mut expired = claims();
    expired["exp"] = json!(1);
    let state = authenticate(&client, &session(es256_token(&expired, &ec, "ec"))).await;
    assert!(!state.authenticated);
    assert!(state.needs_refresh);
    assert_eq!(state.reason, "session_expired");
    assert_eq!(state.session_id, "sess_1");

    // The required claims and the token-family check apply to ES256 tokens.
    for (field, value) in [
        ("exp", None),
        ("sub", None),
        ("sid", None),
        ("auth_time", None),
        ("sub_profile", Some(json!("ai_agent"))),
        ("sub_type", Some(json!("authkit"))),
        ("nbf", Some(json!(9999999999u64))),
    ] {
        let mut claims = claims();
        match value {
            Some(value) => {
                claims[field] = value;
            }
            None => {
                claims.as_object_mut().unwrap().remove(field);
            }
        }
        assert_rejected(authenticate(&client, &session(es256_token(&claims, &ec, "ec"))).await);
    }
}

#[tokio::test]
async fn mixed_jwks_authenticates_rs256_and_es256_tokens_in_both_key_orders() {
    let ec = EcKey::p256();
    let rsa = keys()["trusted"]["jwk"].clone();
    for keys in [
        json!([rsa.clone(), ec.jwk("ec")]),
        json!([ec.jwk("ec"), rsa.clone()]),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":keys}), 1).await;
        let rs256 = session(token(&claims(), "trusted", Some("trusted")));
        assert_authenticated(authenticate(&client, &rs256).await);
        let es256 = session(es256_token(&claims(), &ec, "ec"));
        assert_authenticated(authenticate(&client, &es256).await);
    }
}

#[tokio::test]
async fn rsa_and_ec_keys_that_share_a_kid_each_verify_their_own_algorithm() {
    let ec = EcKey::p256();
    let mut rsa = keys()["trusted"]["jwk"].clone();
    rsa["kid"] = json!("shared");
    for keys in [
        json!([rsa.clone(), ec.jwk("shared")]),
        json!([ec.jwk("shared"), rsa.clone()]),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":keys}), 1).await;
        let rs256 = session(token(&claims(), "trusted", Some("shared")));
        assert_authenticated(authenticate(&client, &rs256).await);
        let es256 = session(es256_token(&claims(), &ec, "shared"));
        assert_authenticated(authenticate(&client, &es256).await);

        // Each algorithm verifies with its own key type only.
        let rs256_with_ec_signature = jws("RS256", "shared", &claims(), |message| ec.sign(message));
        assert_rejected(authenticate(&client, &session(rs256_with_ec_signature)).await);
        let es256_with_rsa_signature = jws("ES256", "shared", &claims(), |message| {
            rsa_sign("trusted", message)
        });
        assert_rejected(authenticate(&client, &session(es256_with_rsa_signature)).await);
    }

    // A second EC key with the same `kid` makes the ES256 key ambiguous. The
    // RS256 key stays unique.
    let (server, client) = setup().await;
    let jwks = json!({"keys":[rsa, ec.jwk("shared"), EcKey::p256().jwk("shared")]});
    serve_keys(&server, jwks, 1).await;
    let rs256 = session(token(&claims(), "trusted", Some("shared")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let es256 = session(es256_token(&claims(), &ec, "shared"));
    assert_rejected(authenticate(&client, &es256).await);
}

#[tokio::test]
async fn rsa_ec_and_okp_keys_that_share_a_kid_each_verify_their_own_algorithms() {
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let ed25519_sign = |message: &[u8]| ed25519.sign(message).as_ref().to_vec();
    let mut rsa = rsa_jwk_with_required_members();
    rsa["kid"] = json!("shared");
    let okp = okp_jwk_with_required_members(&ed25519, "shared");
    let claims = claims();
    let rsa_tokens = || {
        vec![
            rsa_token(Algorithm::RS256, &claims, "trusted", "shared"),
            rsa_token(Algorithm::PS384, &claims, "trusted", "shared"),
        ]
    };
    let es256 = es256_token(&claims, &p256, "shared");
    let es384 = es384_token(&claims, &p384, "shared");
    let eddsa = eddsa_token(&claims, &ed25519, "shared");

    let (server, client) = setup().await;
    let jwks = json!({"keys":[okp.clone(), p384.jwk("shared"), rsa.clone()]});
    serve_keys(&server, jwks, 1).await;
    for jwt in [rsa_tokens(), vec![es384.clone(), eddsa.clone()]].concat() {
        assert_authenticated(authenticate(&client, &session(jwt)).await);
    }
    // Each algorithm verifies with its own key type only.
    for jwt in [
        jws("RS256", "shared", &claims, |message| p384.sign(message)),
        jws("RS256", "shared", &claims, ed25519_sign),
        jws("ES384", "shared", &claims, |message| {
            rsa_sign("trusted", message)
        }),
        jws("ES384", "shared", &claims, ed25519_sign),
        jws("EdDSA", "shared", &claims, |message| {
            rsa_sign("trusted", message)
        }),
        jws("EdDSA", "shared", &claims, |message| p384.sign(message)),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }

    // A second EC key with the same `kid` makes each ECDSA key ambiguous,
    // also when the two keys are on different curves. The RSA key and the
    // OKP key stay unique.
    let (server, client) = setup().await;
    let jwks = json!({"keys":[rsa, p384.jwk("shared"), okp, p256.jwk("shared")]});
    serve_keys(&server, jwks, 1).await;
    for jwt in [rsa_tokens(), vec![eddsa]].concat() {
        assert_authenticated(authenticate(&client, &session(jwt)).await);
    }
    for jwt in [es256, es384] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn keys_that_the_sdk_cannot_use_are_ignored() {
    let ec = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let usable = vec![
        keys()["trusted"]["jwk"].clone(),
        ec.jwk("ec"),
        p384.jwk("p384"),
        okp_jwk(&ed25519, "okp"),
    ];
    // The usable keys are first, last, and between the other entries.
    let mut between = unusable_entries();
    between.insert(3, usable[0].clone());
    between.insert(9, usable[1].clone());
    between.insert(12, usable[2].clone());
    between.insert(16, usable[3].clone());
    for keys in [
        [usable.clone(), unusable_entries()].concat(),
        [unusable_entries(), usable.clone()].concat(),
        between,
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":keys}), 1).await;
        let rs256 = session(token(&claims(), "trusted", Some("trusted")));
        assert_authenticated(authenticate(&client, &rs256).await);
        let es256 = session(es256_token(&claims(), &ec, "ec"));
        assert_authenticated(authenticate(&client, &es256).await);
        let es384 = session(es384_token(&claims(), &p384, "p384"));
        assert_authenticated(authenticate(&client, &es384).await);
        let eddsa = session(eddsa_token(&claims(), &ed25519, "okp"));
        assert_authenticated(authenticate(&client, &eddsa).await);

        // A token whose `kid` names one of the other keys does not verify.
        for kid in [
            "okp",
            "akp",
            "future",
            "oct",
            "p384",
            "other-curve",
            "ec-without-point",
            "rsa-malformed",
            "okp-other-curve",
            "p521",
        ] {
            let rs256 = session(token(&claims(), "trusted", Some(kid)));
            assert_rejected(authenticate(&client, &rs256).await);
            let es256 = session(es256_token(&claims(), &ec, kid));
            assert_rejected(authenticate(&client, &es256).await);
            if kid != "p384" {
                let es384 = session(es384_token(&claims(), &p384, kid));
                assert_rejected(authenticate(&client, &es384).await);
            }
            if kid != "okp" {
                let eddsa = session(eddsa_token(&claims(), &ed25519, kid));
                assert_rejected(authenticate(&client, &eddsa).await);
            }
        }
    }
}

#[tokio::test]
async fn entry_that_gives_no_key_does_not_stop_a_usable_key_with_the_same_kid() {
    let ec = EcKey::p256();
    let rsa = rsa_jwk_with_required_members();
    let rs256 = session(token(&claims(), "trusted", Some("trusted")));
    let es256 = session(es256_token(&claims(), &ec, "trusted"));
    for entry in [
        json!({"kty":"RSA", "kid":"trusted", "n":17, "e":"AQAB"}),
        json!({"kty":"RSA", "kid":"trusted", "n":"not base64url", "e":"AQAB"}),
        json!({"kty":"EC", "crv":"secp256k1", "kid":"trusted", "x":"AA", "y":"AA"}),
        json!({"kty":"EC", "crv":"P-256", "kid":"trusted"}),
        json!({"kty":"OKP", "crv":"Ed448", "kid":"trusted",
            "x":URL_SAFE_NO_PAD.encode([0x5a; 57])}),
        json!({"kty":"oct", "kid":"trusted", "k":"c2VjcmV0"}),
        json!({"kty":"AKP", "kid":"trusted", "alg":"ML-DSA-44", "pub":"AA"}),
        json!({"kty":"FUTURE", "kid":"trusted"}),
        json!({"kid":"trusted"}),
    ] {
        // The entry is before the usable keys, and then after them.
        for keys in [
            json!([entry.clone(), rsa.clone(), ec.jwk("trusted")]),
            json!([rsa.clone(), ec.jwk("trusted"), entry.clone()]),
        ] {
            let (server, client) = setup().await;
            serve_keys(&server, json!({"keys":keys}), 1).await;
            assert_authenticated(authenticate(&client, &rs256).await);
            assert_authenticated(authenticate(&client, &es256).await);
        }
    }
}

#[tokio::test]
async fn keys_need_only_the_required_members() {
    let ec = EcKey::p256();
    let mut ec_with_all_members = ec.jwk("ec");
    ec_with_all_members["alg"] = json!("ES256");
    ec_with_all_members["use"] = json!("sig");
    ec_with_all_members["key_ops"] = json!(["verify"]);
    for keys in [
        // No `alg`, `use`, `x5c` or `x5t#S256` member.
        json!([rsa_jwk_with_required_members(), ec.jwk("ec")]),
        json!([rsa_jwk_with_all_members(), ec_with_all_members]),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":keys}), 1).await;
        let rs256 = session(token(&claims(), "trusted", Some("trusted")));
        assert_authenticated(authenticate(&client, &rs256).await);
        let es256 = session(es256_token(&claims(), &ec, "ec"));
        assert_authenticated(authenticate(&client, &es256).await);
    }
}

#[tokio::test]
async fn algorithm_confusion_tokens_are_rejected() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    let jwks = json!({"keys":[keys()["trusted"]["jwk"], ec.jwk("ec")]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    let mut tokens = vec![
        // An RS256 header whose `kid` names the EC key.
        rsa_token(Algorithm::RS256, &claims, "trusted", "ec"),
        jws("RS256", "ec", &claims, |message| ec.sign(message)),
        jws("RS256", "ec", &claims, |message| {
            der_signature(&ec.sign(message))
        }),
        // An ES256 header whose `kid` names the RSA key.
        es256_token(&claims, &ec, "trusted"),
        jws("ES256", "trusted", &claims, |message| {
            rsa_sign("trusted", message)
        }),
    ];

    // HS256 with a public key as the HMAC secret.
    let rsa = RsaKeyPair::from_der(&rsa_private_der("trusted")).unwrap();
    let rsa_spki = AsDer::<PublicKeyX509Der>::as_der(rsa.public_key()).unwrap();
    let ec_spki = AsDer::<PublicKeyX509Der>::as_der(ec.pair.public_key()).unwrap();
    let rsa_jwk = &keys()["trusted"]["jwk"];
    let modulus = rsa_jwk["n"].as_str().unwrap();
    for secret in [
        pem("PUBLIC KEY", rsa_spki.as_ref()),
        rsa_spki.as_ref().to_vec(),
        pem("RSA PUBLIC KEY", rsa.public_key().as_ref()),
        rsa.public_key().as_ref().to_vec(),
        URL_SAFE_NO_PAD.decode(modulus).unwrap(),
        modulus.as_bytes().to_vec(),
        serde_json::to_vec(rsa_jwk).unwrap(),
        pem("PUBLIC KEY", ec_spki.as_ref()),
        ec_spki.as_ref().to_vec(),
        ec.point().to_vec(),
        ec.point()[1..33].to_vec(),
        serde_json::to_vec(&ec.jwk("ec")).unwrap(),
    ] {
        for kid in ["trusted", "ec"] {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some(kid.to_string());
            tokens.push(encode(&header, &claims, &EncodingKey::from_secret(&secret)).unwrap());
        }
    }

    // No signature algorithm, without a signature and with one.
    for alg in ["none", "None", "NONE", "nOnE"] {
        for kid in ["trusted", "ec"] {
            tokens.push(jws(alg, kid, &claims, |_| Vec::new()));
        }
    }
    tokens.push(jws("none", "trusted", &claims, |message| {
        rsa_sign("trusted", message)
    }));
    tokens.push(jws("none", "ec", &claims, |message| ec.sign(message)));

    for jwt in tokens {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    // The same keys verify tokens that use the algorithm of the key.
    let rs256 = session(token(&claims, "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let es256 = session(es256_token(&claims, &ec, "ec"));
    assert_authenticated(authenticate(&client, &es256).await);
}

#[tokio::test]
async fn each_key_authenticates_tokens_of_the_algorithms_for_its_type_and_curve() {
    let (server, client) = setup().await;
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    // The keys have no `alg` member. The type and the curve of each key
    // decide which algorithms verify. The SDK has no list of algorithms.
    let jwks = json!({"keys":[
        rsa_jwk_with_required_members(),
        p256.jwk("p256"),
        p384.jwk("p384"),
        okp_jwk_with_required_members(&ed25519, "okp"),
    ]});
    serve_keys(&server, jwks, 1).await;
    let signers: [&dyn Fn(&Value) -> String; 9] = [
        &|claims| rsa_token(Algorithm::RS256, claims, "trusted", "trusted"),
        &|claims| rsa_token(Algorithm::RS384, claims, "trusted", "trusted"),
        &|claims| rsa_token(Algorithm::RS512, claims, "trusted", "trusted"),
        &|claims| rsa_token(Algorithm::PS256, claims, "trusted", "trusted"),
        &|claims| rsa_token(Algorithm::PS384, claims, "trusted", "trusted"),
        &|claims| rsa_token(Algorithm::PS512, claims, "trusted", "trusted"),
        &|claims| es256_token(claims, &p256, "p256"),
        &|claims| es384_token(claims, &p384, "p384"),
        &|claims| eddsa_token(claims, &ed25519, "okp"),
    ];
    for signed in signers {
        let data = session(signed(&claims()));
        for client in [client.clone(), client.clone()] {
            assert_authenticated(authenticate(&client, &data).await);
        }

        // An expired token signals a refresh for each algorithm.
        let mut expired = claims();
        expired["exp"] = json!(1);
        let state = authenticate(&client, &session(signed(&expired))).await;
        assert!(!state.authenticated);
        assert!(state.needs_refresh);
        assert_eq!(state.reason, "session_expired");
        assert_eq!(state.session_id, "sess_1");

        // The required claims and the token-family check apply to each algorithm.
        for (field, value) in [
            ("exp", None),
            ("sub", None),
            ("sid", None),
            ("auth_time", None),
            ("sub_profile", Some(json!("ai_agent"))),
            ("sub_type", Some(json!("authkit"))),
            ("nbf", Some(json!(9999999999u64))),
        ] {
            let mut claims = claims();
            match value {
                Some(value) => {
                    claims[field] = value;
                }
                None => {
                    claims.as_object_mut().unwrap().remove(field);
                }
            }
            assert_rejected(authenticate(&client, &session(signed(&claims))).await);
        }
    }
}

#[tokio::test]
async fn algorithm_names_with_a_different_letter_case_or_a_space_are_rejected() {
    let (server, client) = setup().await;
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    // The keys have no `alg` member, so only the `alg` of the token can cause
    // the rejection. Each token has a valid signature.
    let jwks = json!({"keys":[
        rsa_jwk_with_required_members(),
        p256.jwk("p256"),
        p384.jwk("p384"),
        okp_jwk_with_required_members(&ed25519, "okp"),
    ]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    let mut tokens = Vec::new();
    // An algorithm name is case-sensitive, and it has no other characters.
    for alg in ["rs256", "Rs256", "RS256 ", " RS256"] {
        tokens.push(jws(alg, "trusted", &claims, |message| {
            rsa_sign("trusted", message)
        }));
    }
    for alg in ["es256", "Es256", "ES256 ", " ES256"] {
        tokens.push(jws(alg, "p256", &claims, |message| p256.sign(message)));
    }
    for alg in ["es384", "Es384", "ES384 ", " ES384"] {
        tokens.push(jws(alg, "p384", &claims, |message| p384.sign(message)));
    }
    for alg in ["eddsa", "EDDSA", "Eddsa", "EdDSA ", " EdDSA"] {
        tokens.push(jws(alg, "okp", &claims, |message| {
            ed25519.sign(message).as_ref().to_vec()
        }));
    }
    for jwt in tokens {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    let rs256 = session(token(&claims, "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let es256 = session(es256_token(&claims, &p256, "p256"));
    assert_authenticated(authenticate(&client, &es256).await);
    let es384 = session(es384_token(&claims, &p384, "p384"));
    assert_authenticated(authenticate(&client, &es384).await);
    let eddsa = session(eddsa_token(&claims, &ed25519, "okp"));
    assert_authenticated(authenticate(&client, &eddsa).await);
}

#[tokio::test]
async fn algorithms_that_the_jwt_library_cannot_read_are_rejected_without_a_jwks_request() {
    let (server, client) = setup().await;
    let p521 = EcKey::p521();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let jwks = json!({"keys":[
        p521.jwk("p521"),
        okp_jwk_with_required_members(&ed25519, "okp"),
        json!({"kty":"AKP", "kid":"akp", "alg":"ML-DSA-44", "use":"sig",
            "pub":URL_SAFE_NO_PAD.encode([0x5a; 1312])}),
        json!({"kty":"FUTURE", "kid":"future", "alg":"FUTURE-1"}),
    ]});
    serve_keys(&server, jwks, 0).await;
    let claims = claims();
    // The JWT library of this SDK version does not read these `alg` names.
    // The first two tokens have a valid signature from the key of their `kid`.
    // If a later library version reads a name, move its token to an accept test.
    for jwt in [
        jws("ES512", "p521", &claims, |message| p521.sign(message)),
        jws("Ed25519", "okp", &claims, |message| {
            ed25519.sign(message).as_ref().to_vec()
        }),
        jws("ML-DSA-44", "akp", &claims, |_| vec![0; 2420]),
        jws("FUTURE-1", "future", &claims, |_| vec![0; 64]),
        jws("", "okp", &claims, |message| {
            ed25519.sign(message).as_ref().to_vec()
        }),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn mac_and_unsigned_tokens_are_rejected_without_a_jwks_request() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    let rsa = RsaKeyPair::from_der(&rsa_private_der("trusted")).unwrap();
    let rsa_spki = AsDer::<PublicKeyX509Der>::as_der(rsa.public_key()).unwrap();
    let ec_spki = AsDer::<PublicKeyX509Der>::as_der(ec.pair.public_key()).unwrap();
    let shared = b"a secret that the token and the key set share";
    let oct = |kid: &str, secret: &[u8]| json!({"kty":"oct", "kid":kid, "k":URL_SAFE_NO_PAD.encode(secret)});
    // The key set has each MAC secret as an `oct` entry with the `kid` of the
    // token. Two secrets are the bytes of a public key of the key set.
    let jwks = json!({"keys":[
        keys()["trusted"]["jwk"],
        ec.jwk("ec"),
        oct("trusted", rsa_spki.as_ref()),
        oct("ec", ec_spki.as_ref()),
        oct("oct", shared),
        json!({"kty":"oct", "kid":"oct-with-all-members", "alg":"HS256", "use":"sig",
            "key_ops":["verify"], "k":URL_SAFE_NO_PAD.encode(shared)}),
    ]});
    serve_keys(&server, jwks.clone(), 0).await;
    let claims = claims();
    let mut tokens = Vec::new();
    for algorithm in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
        tokens.push(mac_token(algorithm, &claims, rsa_spki.as_ref(), "trusted"));
        tokens.push(mac_token(algorithm, &claims, ec_spki.as_ref(), "ec"));
        tokens.push(mac_token(algorithm, &claims, shared, "oct"));
        tokens.push(mac_token(
            algorithm,
            &claims,
            shared,
            "oct-with-all-members",
        ));
    }
    for kid in ["trusted", "ec", "oct"] {
        tokens.push(jws("none", kid, &claims, |_| Vec::new()));
    }
    for jwt in &tokens {
        assert_rejected(authenticate(&client, &session(jwt.clone())).await);
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    // The result is the same when the client has the key set in its cache.
    server.reset().await;
    serve_keys(&server, jwks, 1).await;
    let rs256 = session(token(&claims, "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let es256 = session(es256_token(&claims, &ec, "ec"));
    assert_authenticated(authenticate(&client, &es256).await);
    for jwt in tokens {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn token_algorithm_must_be_equal_to_the_alg_member_of_the_key() {
    let (server, client) = setup().await;
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let with_alg = |mut jwk: Value, kid: &str, alg: &str| {
        jwk["kid"] = json!(kid);
        jwk["alg"] = json!(alg);
        jwk
    };
    let rsa = rsa_jwk_with_required_members;
    let okp = || okp_jwk_with_required_members(&ed25519, "okp");
    let jwks = json!({"keys":[
        with_alg(rsa(), "rsa-rs256", "RS256"),
        with_alg(rsa(), "rsa-rs512", "RS512"),
        with_alg(rsa(), "rsa-ps256", "PS256"),
        with_alg(rsa(), "rsa-lower-case", "ps256"),
        with_alg(rsa(), "rsa-es256", "ES256"),
        with_alg(rsa(), "rsa-empty", ""),
        with_alg(p256.jwk("p256"), "p256-es256", "ES256"),
        with_alg(p256.jwk("p256"), "p256-es384", "ES384"),
        with_alg(p384.jwk("p384"), "p384-es384", "ES384"),
        with_alg(p384.jwk("p384"), "p384-es256", "ES256"),
        with_alg(okp(), "okp-eddsa", "EdDSA"),
        with_alg(okp(), "okp-ed25519", "Ed25519"),
        with_alg(okp(), "okp-es256", "ES256"),
    ]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    // Each token has a valid signature from the key that its `kid` names. A
    // token authenticates only if its `alg` is the `alg` member of the key.
    let verdicts = [
        ("rsa-rs256", Some(Algorithm::RS256)),
        ("rsa-rs512", Some(Algorithm::RS512)),
        ("rsa-ps256", Some(Algorithm::PS256)),
        ("rsa-lower-case", None),
        ("rsa-es256", None),
        ("rsa-empty", None),
    ];
    for (kid, key_algorithm) in verdicts {
        for algorithm in [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
        ] {
            let jwt = rsa_token(algorithm, &claims, "trusted", kid);
            let state = authenticate(&client, &session(jwt)).await;
            if key_algorithm == Some(algorithm) {
                assert_authenticated(state);
            } else {
                assert_rejected(state);
            }
        }
    }
    for jwt in [
        es256_token(&claims, &p256, "p256-es256"),
        es384_token(&claims, &p384, "p384-es384"),
        eddsa_token(&claims, &ed25519, "okp-eddsa"),
    ] {
        assert_authenticated(authenticate(&client, &session(jwt)).await);
    }
    for jwt in [
        es256_token(&claims, &p256, "p256-es384"),
        es384_token(&claims, &p384, "p384-es256"),
        eddsa_token(&claims, &ed25519, "okp-ed25519"),
        eddsa_token(&claims, &ed25519, "okp-es256"),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn token_algorithm_must_fit_the_type_and_the_curve_of_the_key() {
    let (server, client) = setup().await;
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let ed25519_sign = |message: &[u8]| ed25519.sign(message).as_ref().to_vec();
    // The keys have no `alg` member, so only the type and the curve of the
    // key can cause a rejection.
    let jwks = json!({"keys":[
        rsa_jwk_with_required_members(),
        p256.jwk("p256"),
        p384.jwk("p384"),
        okp_jwk_with_required_members(&ed25519, "okp"),
    ]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    let mut tokens = Vec::new();
    // The `kid` names a key of a different type or curve. The signature is
    // valid for the key of the signer.
    for kid in ["p256", "p384", "okp"] {
        for algorithm in [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::PS256,
            Algorithm::PS512,
        ] {
            tokens.push(rsa_token(algorithm, &claims, "trusted", kid));
        }
    }
    for kid in ["trusted", "p384", "okp"] {
        tokens.push(es256_token(&claims, &p256, kid));
    }
    for kid in ["trusted", "p256", "okp"] {
        tokens.push(es384_token(&claims, &p384, kid));
    }
    for kid in ["trusted", "p256", "p384"] {
        tokens.push(eddsa_token(&claims, &ed25519, kid));
    }
    // The key of the `kid` signs, but the `alg` of the token does not fit
    // the type or the curve of that key.
    tokens.push(jws("ES384", "p256", &claims, |message| p256.sign(message)));
    tokens.push(jws("ES256", "p384", &claims, |message| p384.sign(message)));
    for alg in ["RS256", "PS256", "EdDSA"] {
        tokens.push(jws(alg, "p256", &claims, |message| p256.sign(message)));
        tokens.push(jws(alg, "p384", &claims, |message| p384.sign(message)));
    }
    for alg in ["RS256", "PS384", "ES256", "ES384"] {
        tokens.push(jws(alg, "okp", &claims, ed25519_sign));
    }
    for alg in ["ES256", "ES384", "EdDSA"] {
        tokens.push(jws(alg, "trusted", &claims, |message| {
            rsa_sign("trusted", message)
        }));
    }
    for jwt in tokens {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    // Each key verifies a token with an algorithm for its type and curve.
    for jwt in [
        token(&claims, "trusted", Some("trusted")),
        es256_token(&claims, &p256, "p256"),
        es384_token(&claims, &p384, "p384"),
        eddsa_token(&claims, &ed25519, "okp"),
    ] {
        assert_authenticated(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn keys_with_a_curve_name_or_a_coordinate_size_that_does_not_fit_are_rejected() {
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let claims = claims();
    let es256 = session(es256_token(&claims, &p256, "key"));
    let es384 = session(es384_token(&claims, &p384, "key"));
    let eddsa = session(eddsa_token(&claims, &ed25519, "key"));
    let okp = || okp_jwk_with_required_members(&ed25519, "key");
    let changed = |mut jwk: Value, member: &str, value: Value| {
        jwk[member] = value;
        jwk
    };
    let ed25519_spki = AsDer::<PublicKeyX509Der>::as_der(ed25519.public_key()).unwrap();
    let ed25519_x = ed25519.public_key().as_ref();
    // An EC key with the curve name `crv` and the point of `key`. `x` has the
    // first `x_len` bytes of the point. `y` has the other bytes. The JWT
    // library reads `x` and then `y` as one point. Thus it gets the full point.
    let divided = |key: &EcKey, crv: &str, x_len: usize| {
        let (x, y) = key.point()[1..].split_at(x_len);
        json!({"kty":"EC", "crv":crv, "kid":"key",
            "x":URL_SAFE_NO_PAD.encode(x), "y":URL_SAFE_NO_PAD.encode(y)})
    };
    let mut okp_without_crv = okp();
    okp_without_crv.as_object_mut().unwrap().remove("crv");
    // Each token has a valid signature from the key of the key set. Only the
    // curve name, the key type or a coordinate size of the key is incorrect.
    for (key, data) in [
        // A P-384 point with the name of a different curve.
        (changed(p384.jwk("key"), "crv", json!("P-256")), &es384),
        (changed(p384.jwk("key"), "crv", json!("P-521")), &es384),
        (changed(p384.jwk("key"), "crv", json!("Ed25519")), &es384),
        (changed(p384.jwk("key"), "crv", json!("secp384r1")), &es384),
        // A P-256 point with the name of a different curve.
        (changed(p256.jwk("key"), "crv", json!("P-521")), &es256),
        (changed(p256.jwk("key"), "crv", json!("Ed25519")), &es256),
        (changed(p256.jwk("key"), "crv", json!("p-256")), &es256),
        // The P-384 point with the correct name, divided into 47 and 49 bytes.
        (divided(&p384, "P-384", 47), &es384),
        // A point with the name of a different curve, divided so that one
        // coordinate has the size for that name. In each pair, only the size
        // of `x` is incorrect in the first key. Only the size of `y` is
        // incorrect in the second key.
        (divided(&p384, "P-256", 64), &es384),
        (divided(&p384, "P-256", 32), &es384),
        (divided(&p256, "P-384", 16), &es256),
        (divided(&p256, "P-384", 48), &es256),
        // An Ed25519 key with the name of a different curve, or with no name.
        (changed(okp(), "crv", json!("P-256")), &eddsa),
        (changed(okp(), "crv", json!("P-384")), &eddsa),
        (changed(okp(), "crv", json!("Ed448")), &eddsa),
        (changed(okp(), "crv", json!("X25519")), &eddsa),
        (changed(okp(), "crv", json!("ed25519")), &eddsa),
        (okp_without_crv, &eddsa),
        // An Ed25519 key that is not 32 bytes. The first one is the same key
        // in the X.509 form.
        (
            changed(
                okp(),
                "x",
                json!(URL_SAFE_NO_PAD.encode(ed25519_spki.as_ref())),
            ),
            &eddsa,
        ),
        (
            changed(okp(), "x", json!(URL_SAFE_NO_PAD.encode(&ed25519_x[..31]))),
            &eddsa,
        ),
        (
            changed(
                okp(),
                "x",
                json!(URL_SAFE_NO_PAD.encode([ed25519_x, &[0]].concat())),
            ),
            &eddsa,
        ),
        // A key type that does not fit the curve name.
        (changed(p256.jwk("key"), "kty", json!("OKP")), &es256),
        (changed(okp(), "kty", json!("EC")), &eddsa),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":[key]}), 1).await;
        assert_rejected(authenticate(&client, data).await);
    }
    // The keys with no change verify the same tokens.
    for (key, data) in [
        (p256.jwk("key"), &es256),
        (p384.jwk("key"), &es384),
        (okp(), &eddsa),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":[key]}), 1).await;
        assert_authenticated(authenticate(&client, data).await);
    }
}

#[tokio::test]
async fn rsa_keys_of_2048_3072_and_4096_bits_authenticate_rs256_tokens() {
    let (server, client) = setup().await;
    let rsa3072 = RsaKey::generate(KeySize::Rsa3072);
    let rsa4096 = RsaKey::generate(KeySize::Rsa4096);
    let rsa2048 = rsa_jwk_with_required_members();
    let modulus = rsa2048["n"].as_str().unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(modulus).unwrap().len(), 256);
    assert_eq!(rsa3072.0.public_modulus_len(), 384);
    assert_eq!(rsa4096.0.public_modulus_len(), 512);
    let jwks = json!({"keys":[rsa2048, rsa3072.jwk("rsa3072"), rsa4096.jwk("rsa4096")]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    for jwt in [
        token(&claims, "trusted", Some("trusted")),
        jws("RS256", "rsa3072", &claims, |message| rsa3072.sign(message)),
        jws("RS256", "rsa4096", &claims, |message| rsa4096.sign(message)),
    ] {
        assert_authenticated(authenticate(&client, &session(jwt)).await);
    }
    // Each key verifies only its own signatures.
    for jwt in [
        token(&claims, "trusted", Some("rsa3072")),
        token(&claims, "trusted", Some("rsa4096")),
        jws("RS256", "trusted", &claims, |message| rsa3072.sign(message)),
        jws("RS256", "rsa4096", &claims, |message| rsa3072.sign(message)),
        jws("RS256", "trusted", &claims, |message| rsa4096.sign(message)),
        jws("RS256", "rsa3072", &claims, |message| rsa4096.sign(message)),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
}

#[tokio::test]
async fn key_members_of_the_token_header_have_no_effect() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let claims = claims();
    // The header has the public key of a different signer. It also has URLs
    // of a different key set and of a certificate, on a server that records
    // each request.
    let header = json!({"alg":"RS256", "typ":"JWT", "kid":"trusted",
        "jwk":keys()["attacker"]["jwk"],
        "jku":format!("{}/sso/jwks/attacker", server.uri()),
        "x5u":format!("{}/attacker.pem", server.uri()),
        "x5c":["dGVzdCBvbmx5"]});
    let forged = jws_with_header(&header, &claims, |message| rsa_sign("attacker", message));
    assert_rejected(authenticate(&client, &session(forged)).await);
    // The same members do not stop a token that the key of the JWKS signs.
    let signed = jws_with_header(&header, &claims, |message| rsa_sign("trusted", message));
    assert_authenticated(authenticate(&client, &session(signed)).await);
    // The SDK requests only the JWKS of the client.
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/sso/jwks/client_test");
}

#[tokio::test]
async fn tokens_with_a_crit_header_are_rejected() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    let jwks = json!({"keys":[keys()["trusted"]["jwk"], ec.jwk("ec")]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    // Each token has a valid signature. The extension member is a string, so
    // only the `crit` member can cause the rejection.
    let signed = |alg: &str, crit: Option<&Value>| {
        let kid = if alg == "RS256" { "trusted" } else { "ec" };
        let mut header = json!({"alg":alg, "typ":"JWT", "kid":kid, "urn:example:ext":"1"});
        if let Some(crit) = crit {
            header["crit"] = crit.clone();
        }
        jws_with_header(&header, &claims, |message| match alg {
            "RS256" => rsa_sign("trusted", message),
            _ => ec.sign(message),
        })
    };
    for crit in [
        json!(["urn:example:ext"]),
        json!(["exp"]),
        json!(["b64"]),
        json!([]),
        json!(null),
        json!("urn:example:ext"),
        json!(true),
    ] {
        for alg in ["RS256", "ES256"] {
            assert_rejected(authenticate(&client, &session(signed(alg, Some(&crit)))).await);
        }
    }
    // The same tokens without the `crit` member authenticate.
    for alg in ["RS256", "ES256"] {
        assert_authenticated(authenticate(&client, &session(signed(alg, None))).await);
    }
}

#[tokio::test]
async fn jwks_request_sends_the_sdk_user_agent_and_no_api_key() {
    let (server, client) = setup().await;
    serve_keys(&server, json!({"keys":[keys()["trusted"]["jwk"]]}), 1).await;
    let rs256 = session(token(&claims(), "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.get("user-agent").unwrap(),
        concat!("workos-rust/", env!("CARGO_PKG_VERSION"))
    );
    assert!(requests[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn es256_token_whose_kid_names_a_key_on_a_different_curve_is_rejected() {
    let (server, client) = setup().await;
    let p256 = EcKey::p256();
    let p384 = EcKey::p384();
    // A P-384 point that has the P-256 curve name.
    let mut mislabeled = p384.jwk("mislabeled");
    mislabeled["crv"] = json!("P-256");
    let jwks = json!({"keys":[p256.jwk("p256"), p384.jwk("p384"), mislabeled]});
    serve_keys(&server, jwks, 1).await;
    let claims = claims();
    for jwt in [
        es256_token(&claims, &p384, "p384"),
        es256_token(&claims, &p256, "p384"),
        es256_token(&claims, &p384, "mislabeled"),
        es256_token(&claims, &p256, "mislabeled"),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    let es256 = session(es256_token(&claims, &p256, "p256"));
    assert_authenticated(authenticate(&client, &es256).await);
}

#[tokio::test]
async fn es256_signatures_that_are_changed_or_not_64_bytes_are_rejected() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    serve_keys(&server, json!({"keys":[ec.jwk("ec")]}), 1).await;
    let valid = es256_token(&claims(), &ec, "ec");
    let parts: Vec<_> = valid.split('.').collect();
    let mut forged = claims();
    forged["permissions"] = json!(["*"]);
    for jwt in [
        // One changed bit in `r` and one in `s`.
        with_signature(&valid, |mut signature| {
            signature[10] ^= 0x01;
            signature
        }),
        with_signature(&valid, |mut signature| {
            signature[63] ^= 0x80;
            signature
        }),
        // 63 bytes and 65 bytes.
        with_signature(&valid, |mut signature| {
            signature.truncate(63);
            signature
        }),
        with_signature(&valid, |mut signature| {
            signature.push(0);
            signature
        }),
        with_signature(&valid, |mut signature| {
            signature.insert(0, 0);
            signature
        }),
        // Other forms and lengths.
        with_signature(&valid, |signature| der_signature(&signature)),
        with_signature(&valid, |signature| {
            [&signature[32..], &signature[..32]].concat()
        }),
        with_signature(&valid, |signature| [signature.clone(), signature].concat()),
        with_signature(&valid, |_| Vec::new()),
        with_signature(&valid, |_| vec![0; 64]),
        // A changed payload, and a signature from a different key.
        format!("{}.{}.{}", parts[0], segment(&forged), parts[2]),
        es256_token(&claims(), &EcKey::p256(), "ec"),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    assert_authenticated(authenticate(&client, &session(valid)).await);
}

#[tokio::test]
async fn es384_and_eddsa_signatures_that_are_changed_or_have_an_incorrect_size_are_rejected() {
    let (server, client) = setup().await;
    let p384 = EcKey::p384();
    let ed25519 = Ed25519KeyPair::generate().unwrap();
    let jwks = json!({"keys":[p384.jwk("p384"), okp_jwk(&ed25519, "okp")]});
    serve_keys(&server, jwks, 1).await;
    let es384 = es384_token(&claims(), &p384, "p384");
    let eddsa = eddsa_token(&claims(), &ed25519, "okp");
    let parts: Vec<_> = es384.split('.').collect();
    let mut forged = claims();
    forged["permissions"] = json!(["*"]);
    for jwt in [
        // ES384: one changed bit in `r` and one in `s`.
        with_signature(&es384, |mut signature| {
            signature[10] ^= 0x01;
            signature
        }),
        with_signature(&es384, |mut signature| {
            signature[95] ^= 0x80;
            signature
        }),
        // 95 bytes and 97 bytes.
        with_signature(&es384, |mut signature| {
            signature.truncate(95);
            signature
        }),
        with_signature(&es384, |mut signature| {
            signature.push(0);
            signature
        }),
        with_signature(&es384, |mut signature| {
            signature.insert(0, 0);
            signature
        }),
        // Other forms and lengths. One has the size of an ES256 signature.
        with_signature(&es384, |signature| der_signature(&signature)),
        with_signature(&es384, |signature| {
            [&signature[48..], &signature[..48]].concat()
        }),
        with_signature(&es384, |signature| [signature.clone(), signature].concat()),
        with_signature(&es384, |mut signature| {
            signature.truncate(64);
            signature
        }),
        with_signature(&es384, |_| Vec::new()),
        with_signature(&es384, |_| vec![0; 96]),
        // A changed payload, and a signature from a different key.
        format!("{}.{}.{}", parts[0], segment(&forged), parts[2]),
        es384_token(&claims(), &EcKey::p384(), "p384"),
        // EdDSA: one changed bit, 63 bytes, 65 bytes and other lengths.
        with_signature(&eddsa, |mut signature| {
            signature[10] ^= 0x01;
            signature
        }),
        with_signature(&eddsa, |mut signature| {
            signature.truncate(63);
            signature
        }),
        with_signature(&eddsa, |mut signature| {
            signature.push(0);
            signature
        }),
        with_signature(&eddsa, |signature| [signature.clone(), signature].concat()),
        with_signature(&eddsa, |_| Vec::new()),
        with_signature(&eddsa, |_| vec![0; 64]),
        // A signature from a different key.
        eddsa_token(&claims(), &Ed25519KeyPair::generate().unwrap(), "okp"),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    assert_authenticated(authenticate(&client, &session(es384)).await);
    assert_authenticated(authenticate(&client, &session(eddsa)).await);
}

#[tokio::test]
async fn keys_bound_to_a_different_algorithm_use_or_curve_are_rejected() {
    let ec = EcKey::p256();
    let es256 = session(es256_token(&claims(), &ec, "ec"));
    let (x, y) = ec.point()[1..].split_at(32);
    let mut off_curve = y.to_vec();
    off_curve[31] ^= 0x01;
    for (field, value) in [
        ("alg", Some(json!("RS256"))),
        ("alg", Some(json!("ES384"))),
        ("alg", Some(json!("HS256"))),
        ("alg", Some(json!("es256"))),
        ("use", Some(json!("enc"))),
        ("key_ops", Some(json!(["sign"]))),
        ("kty", Some(json!("RSA"))),
        ("kty", Some(json!("OKP"))),
        ("kty", None),
        ("crv", Some(json!("P-384"))),
        ("crv", Some(json!("secp256k1"))),
        ("crv", Some(json!(256))),
        ("crv", None),
        ("x", None),
        ("y", None),
        ("x", Some(json!(1))),
        ("x", Some(json!("not base64url"))),
        // A coordinate of 31 bytes, and one of 33 bytes with a leading zero.
        ("x", Some(json!(URL_SAFE_NO_PAD.encode(&x[..31])))),
        ("x", Some(json!(URL_SAFE_NO_PAD.encode([&[0], x].concat())))),
        // Points that are not on the curve.
        ("y", Some(json!(URL_SAFE_NO_PAD.encode(off_curve)))),
        ("y", Some(json!(URL_SAFE_NO_PAD.encode([0; 32])))),
    ] {
        let (server, client) = setup().await;
        let mut key = ec.jwk("ec");
        match value {
            Some(value) => {
                key[field] = value;
            }
            None => {
                key.as_object_mut().unwrap().remove(field);
            }
        }
        serve_keys(&server, json!({"keys":[key]}), 1).await;
        assert_rejected(authenticate(&client, &es256).await);
    }

    let rs256 = session(token(&claims(), "trusted", Some("trusted")));
    let rsa_with_alg = |alg: &str| {
        let mut jwk = keys()["trusted"]["jwk"].clone();
        jwk["alg"] = json!(alg);
        jwk
    };
    // The correct point, divided into 31 and 33 bytes. The coordinates give
    // the same 64 bytes when they are joined.
    let mut divided_incorrectly = ec.jwk("ec");
    divided_incorrectly["x"] = json!(URL_SAFE_NO_PAD.encode(&ec.point()[1..32]));
    divided_incorrectly["y"] = json!(URL_SAFE_NO_PAD.encode(&ec.point()[32..]));
    for (keys, data) in [
        (json!([divided_incorrectly]), &es256),
        // An RSA key whose `alg` member is not exactly the `alg` of the token.
        (json!([rsa_with_alg("ES256")]), &rs256),
        (json!([rsa_with_alg("PS256")]), &rs256),
        (json!([rsa_with_alg("rs256")]), &rs256),
        // Two EC keys with the `kid` of the token.
        (json!([ec.jwk("ec"), EcKey::p256().jwk("ec")]), &es256),
    ] {
        let (server, client) = setup().await;
        serve_keys(&server, json!({"keys":keys}), 1).await;
        assert_rejected(authenticate(&client, data).await);
    }
}

#[tokio::test]
async fn unknown_kids_start_one_refresh_and_then_wait_for_the_cooldown() {
    let (server, client) = setup().await;
    let ec = EcKey::p256();
    let jwks = json!({"keys":[keys()["trusted"]["jwk"], ec.jwk("ec")]});
    // One usual fetch and one refresh, not one refresh for each unknown `kid`.
    serve_keys(&server, jwks, 2).await;
    for jwt in [
        es256_token(&claims(), &ec, "missing"),
        token(&claims(), "trusted", Some("missing")),
        es256_token(&claims(), &ec, "other"),
        token(&claims(), "trusted", Some("other")),
    ] {
        assert_rejected(authenticate(&client, &session(jwt)).await);
    }
    let rs256 = session(token(&claims(), "trusted", Some("trusted")));
    assert_authenticated(authenticate(&client, &rs256).await);
    let es256 = session(es256_token(&claims(), &ec, "ec"));
    assert_authenticated(authenticate(&client, &es256).await);
}

#[tokio::test]
async fn jwks_without_a_usable_key_list_fails_closed_for_es256() {
    let ec = EcKey::p256();
    for body in [
        json!({"keys":[]}),
        json!({"keys":{"ec":ec.jwk("ec")}}),
        json!({"keys":"ec"}),
        json!({}),
        json!([ec.jwk("ec")]),
        json!({"keys":["ec", 1, null]}),
    ] {
        let (server, client) = setup().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let es256 = session(es256_token(&claims(), &ec, "ec"));
        assert_rejected(authenticate(&client, &es256).await);
    }
}
