# V4 Migration Guide

This guide lists the breaking changes between `workos` 3.7.0 and 4.0.0. For each change, it shows how to update your code. Section 7 also gives the change of `reqwest` in version 4.0.1.

## At a Glance

- Acronyms in generated type names and variant names now have one capital letter. For example, `SSOTokenResponse` is now `SsoTokenResponse`.
- Version 4.0.0 removes `client.pipes_provider()`. Its methods are now on `client.pipes()`.
- Four Directory Sync operations have new names.
- Three fields are now an `Option`, and nine structs have new fields.
- The `workos::Error` enum has a new variant.
- The SDK now requires `jsonwebtoken` 10.4.0, and the session verifier has new rules.
- Version 4.0.1 changes `reqwest` from 0.12 to 0.13. This changes the type that `ReqwestTransport::from_client` takes and the source of the TLS root certificates.

The JSON that the SDK sends and reads does not change. The compiler reports each of these changes, with the exception of the session rules in section 8 and the TLS root certificates in section 7.

## How to Upgrade

1. Change the version of the `workos` dependency in your `Cargo.toml`:

   ```toml
   workos = "4"
   ```

2. Run `cargo check`.
3. Correct each compiler error. The table below shows the applicable section for each error. For most new names, the compiler shows the new name in a `help` note.
4. Run your tests.

| Compiler message | Section |
| --- | --- |
| ``error[E0432]: unresolved import `workos::SSOTokenResponse` `` | 1 |
| ``error[E0599]: no variant, associated function, or constant named `OktaSAML` found for enum `ConnectionType` `` | 1 |
| ``error[E0432]: unresolved import `workos::pipes_provider` `` | 2 |
| ``error[E0599]: no method named `pipes_provider` found for reference `&Client` `` | 2 |
| ``error[E0599]: no method named `list_directory_groups` found for struct `DirectorySyncApi<'a>` `` | 3 |
| ``error[E0599]: no method named `expose` found for enum `Option<T>` `` | 4 |
| ``error[E0308]: mismatched types``, with ``expected `Option<String>`, found `String` `` | 4 |
| ``error[E0063]: missing fields `allowed_auth_methods` and `permissions_enforcement` in initializer of `AgentBlueprintsCreateRequest` `` | 5 |
| ``error[E0004]: non-exhaustive patterns: `&workos::Error::WorkloadIdentity(_)` not covered`` | 6 |
| ``error[E0308]: mismatched types``, with ``two different versions of crate `reqwest` are being used`` | 7 |

## 1. Acronyms in Names

In 3.7.0, the acronyms `SSO`, `SAML`, `SCIM` and `JWT` are in capital letters in generated type names and variant names. In 4.0.0, each acronym has one capital letter.

| Text in 3.7.0 | Text in 4.0.0 | Example |
| --- | --- | --- |
| `SSO` | `Sso` | `SSOTokenResponse` is now `SsoTokenResponse` |
| `SAML` | `Saml` | `ConnectionType::OktaSAML` is now `ConnectionType::OktaSaml` |
| `SCIM` | `Scim` | `DirectoryType::OktaSCIMV20` is now `DirectoryType::OktaScimV20` |
| `JWT` | `Jwt` | `JWTTemplateResponse` is now `JwtTemplateResponse` |

The rule changes 44 structs, 4 enums and 211 variants of 28 enums. Appendix A lists each type, and appendix B lists each variant.

### Names that do not change

- Method names, field names and module names do not change. They have no capital letters. Examples are `client.sso()`, `workos::sso` and `create_connection_saml_idp_signing_cert`.
- Names with `OAuth` do not change, for example `SsoProvider::GoogleOAuth`.
- The helper types in `workos::helpers` do not change, for example `SsoHelper` and `SsoAuthorizationUrlParams`.

### Before

```rust
use workos::{Connection, ConnectionType, DirectoryType, SSOProvider, SSOTokenResponse};

pub fn is_okta_saml(connection: &Connection) -> bool {
    connection.connection_type == ConnectionType::OktaSAML
}

pub fn is_okta_scim(directory_type: &DirectoryType) -> bool {
    matches!(directory_type, DirectoryType::OktaSCIMV20)
}

pub fn provider() -> SSOProvider {
    SSOProvider::GoogleOAuth
}

pub fn profile_id(response: &SSOTokenResponse) -> &str {
    &response.profile.id
}
```

### After

```rust
use workos::{Connection, ConnectionType, DirectoryType, SsoProvider, SsoTokenResponse};

pub fn is_okta_saml(connection: &Connection) -> bool {
    connection.connection_type == ConnectionType::OktaSaml
}

pub fn is_okta_scim(directory_type: &DirectoryType) -> bool {
    matches!(directory_type, DirectoryType::OktaScimV20)
}

pub fn provider() -> SsoProvider {
    SsoProvider::GoogleOAuth
}

pub fn profile_id(response: &SsoTokenResponse) -> &str {
    &response.profile.id
}
```

## 2. Pipes Provider

Version 3.7.0 has the accessor `client.pipes_provider()`, the struct `PipesProviderApi` and the module `workos::pipes_provider`. Version 4.0.0 removes them. The methods are now on `client.pipes()`, and the parameter structs are in `workos::pipes`. The method names and the parameters do not change.

| Name in 3.7.0 | Name in 4.0.0 |
| --- | --- |
| `client.pipes_provider()` | `client.pipes()` |
| `PipesProviderApi` | `PipesApi` |
| `workos::pipes_provider::ListOrganizationDataIntegrationConfigurationsParams` | `workos::pipes::ListOrganizationDataIntegrationConfigurationsParams` |
| `workos::pipes_provider::UpdateOrganizationDataIntegrationConfigurationParams` | `workos::pipes::UpdateOrganizationDataIntegrationConfigurationParams` |
| `PipesProviderOwnership` | `PipesOwnership` |

### Before

```rust
use workos::pipes_provider::ListOrganizationDataIntegrationConfigurationsParams;
use workos::{Client, Error, PipesProviderOwnership};

pub async fn configurations(client: &Client) -> Result<(), Error> {
    let params = ListOrganizationDataIntegrationConfigurationsParams {
        ownership: Some(PipesProviderOwnership::Organization),
    };
    let _configurations = client
        .pipes_provider()
        .list_organization_data_integration_configurations("org_01EHZNVPK3SFK441A1RGBFSHRT", params)
        .await?;
    Ok(())
}
```

### After

```rust
use workos::pipes::ListOrganizationDataIntegrationConfigurationsParams;
use workos::{Client, Error, PipesOwnership};

pub async fn configurations(client: &Client) -> Result<(), Error> {
    let params = ListOrganizationDataIntegrationConfigurationsParams {
        ownership: Some(PipesOwnership::Organization),
    };
    let _configurations = client
        .pipes()
        .list_organization_data_integration_configurations("org_01EHZNVPK3SFK441A1RGBFSHRT", params)
        .await?;
    Ok(())
}
```

## 3. Directory Sync

Four operations of `client.directory_sync()` have new names. Each operation also has a `_with_options` method, and each list operation has an `_auto_paging` method. These methods have the same change. The parameters and the return types do not change.

| Method in 3.7.0 | Method in 4.0.0 |
| --- | --- |
| `list_directory_groups` | `list_groups_for_directory` |
| `list_directory_users` | `list_users_for_directory` |
| `get_directory_group` | `get_group_for_directory` |
| `get_directory_user` | `get_user_for_directory` |

Two parameter structs in `workos::directory_sync` have new names.

| Struct in 3.7.0 | Struct in 4.0.0 |
| --- | --- |
| `ListDirectoryGroupsParams` | `ListGroupsForDirectoryParams` |
| `ListDirectoryUsersParams` | `ListUsersForDirectoryParams` |

The methods `list_groups`, `list_users`, `get_group` and `get_user` do not change.

### Before

```rust
use workos::directory_sync::ListDirectoryGroupsParams;
use workos::{Client, Error};

pub async fn groups(client: &Client) -> Result<(), Error> {
    let _page = client
        .directory_sync()
        .list_directory_groups("directory_01ECAZ4NV9QMV47GW873HDCX74", ListDirectoryGroupsParams::default())
        .await?;
    let _group = client
        .directory_sync()
        .get_directory_group("directory_01ECAZ4NV9QMV47GW873HDCX74", "directory_group_01E1JJS84MFPPQ3G655FHTKX6Z")
        .await?;
    Ok(())
}
```

### After

```rust
use workos::directory_sync::ListGroupsForDirectoryParams;
use workos::{Client, Error};

pub async fn groups(client: &Client) -> Result<(), Error> {
    let _page = client
        .directory_sync()
        .list_groups_for_directory("directory_01ECAZ4NV9QMV47GW873HDCX74", ListGroupsForDirectoryParams::default())
        .await?;
    let _group = client
        .directory_sync()
        .get_group_for_directory("directory_01ECAZ4NV9QMV47GW873HDCX74", "directory_group_01E1JJS84MFPPQ3G655FHTKX6Z")
        .await?;
    Ok(())
}
```

## 4. Fields That Are Now an `Option`

| Field | Type in 3.7.0 | Type in 4.0.0 |
| --- | --- | --- |
| `WebhookEndpoint.secret` | `SecretString` | `Option<SecretString>` |
| `ClaimViewResponse.user_code` | `SecretString` | `Option<SecretString>` |
| `AuditLogEvent.occurred_at` | `String` | `Option<String>` |

For a request with a scoped API key, the API gives the secret of a webhook endpoint only in the response that creates the endpoint. In other responses, `WebhookEndpoint.secret` is `None`.

If you give no `occurred_at` for an audit log event, WorkOS uses the time at which it receives the event.

### Before

```rust
use workos::{AuditLogEvent, AuditLogEventActor, AuditLogEventContext, AuditLogEventTarget, WebhookEndpoint};

pub fn secret_length(endpoint: &WebhookEndpoint) -> usize {
    endpoint.secret.expose().len()
}

pub fn event(actor: AuditLogEventActor, target: AuditLogEventTarget, context: AuditLogEventContext) -> AuditLogEvent {
    AuditLogEvent {
        action: "user.signed_in".to_string(),
        occurred_at: "2026-02-02T16:35:39.317Z".to_string(),
        actor,
        targets: vec![target],
        context,
        metadata: None,
        version: None,
    }
}
```

### After

```rust
use workos::{AuditLogEvent, AuditLogEventActor, AuditLogEventContext, AuditLogEventTarget, WebhookEndpoint};

pub fn secret_length(endpoint: &WebhookEndpoint) -> usize {
    endpoint.secret.as_ref().map_or(0, |secret| secret.expose().len())
}

pub fn event(actor: AuditLogEventActor, target: AuditLogEventTarget, context: AuditLogEventContext) -> AuditLogEvent {
    AuditLogEvent {
        action: "user.signed_in".to_string(),
        occurred_at: Some("2026-02-02T16:35:39.317Z".to_string()),
        actor,
        targets: vec![target],
        context,
        metadata: None,
        version: None,
    }
}
```

## 5. Structs With New Fields

A struct literal must give a value for each field. Thus a new public field stops the compilation of each struct literal for that struct. Nine structs have new fields.

Three of these structs are request bodies or parts of them. The new fields are an `Option`, and `None` gives the behavior of 3.7.0.

| Struct | New fields |
| --- | --- |
| `AgentBlueprintsCreateRequest` | `permissions_enforcement`, `allowed_auth_methods` |
| `AgentBlueprintsUpdateRequest` | `permissions_enforcement`, `allowed_auth_methods`, `revoke_existing_grants` |
| `UserManagementLoginRequest` | `organization_id` |

The SDK makes the other six structs from API responses and events. The change has an effect only if your code makes one of them with a struct literal, for example in a test.

| Struct | New fields |
| --- | --- |
| `AgentBlueprint` | `permissions_enforcement`, `allowed_auth_methods`, `scoped_permissions` |
| `AgentBlueprintCreatedData` | `permissions_enforcement`, `allowed_auth_methods`, `scoped_permissions` |
| `AgentBlueprintUpdatedData` | `permissions_enforcement`, `allowed_auth_methods`, `scoped_permissions` |
| `AgentRegistrationClaimCompletedData` | `agent_identity_id`, `agent_identity_merged` |
| `AgentTokenValidation` | `application_grant_id` |
| `ClaimViewResponse` | `agent_client`, `resource`, `organization`, `agent_profiles` |

### The `permissions` field of an agent blueprint request

The type of `permissions` in `AgentBlueprintsCreateRequest` changes from `Option<Vec<String>>` to `Option<Vec<AgentBlueprintsCreateRequestPermissionsOneOf>>`. Put each string in the `String` variant of that enum. `AgentBlueprintsUpdateRequest` has the same change, with the enum `AgentBlueprintsUpdateRequestPermissionsOneOf`.

### Before

```rust
use workos::AgentBlueprintsCreateRequest;

pub fn request() -> AgentBlueprintsCreateRequest {
    AgentBlueprintsCreateRequest {
        name: "Support agent".to_string(),
        description: None,
        permissions: Some(vec!["crm:read".to_string()]),
        invocable_by: None,
        invocable_as: None,
        session_settings: None,
    }
}
```

### After

```rust
use workos::{AgentBlueprintsCreateRequest, AgentBlueprintsCreateRequestPermissionsOneOf};

pub fn request() -> AgentBlueprintsCreateRequest {
    AgentBlueprintsCreateRequest {
        name: "Support agent".to_string(),
        description: None,
        permissions_enforcement: None,
        allowed_auth_methods: None,
        permissions: Some(vec![AgentBlueprintsCreateRequestPermissionsOneOf::String(
            "crm:read".to_string(),
        )]),
        invocable_by: None,
        invocable_as: None,
        session_settings: None,
    }
}
```

## 6. The `Error` Enum

`workos::Error` has a new variant, `WorkloadIdentity(WorkloadIdentityError)`. The enum is not `#[non_exhaustive]`. Thus a `match` on `workos::Error` that has no wildcard arm does not compile.

Add an arm for the new variant, or add a wildcard arm. A client that you make with an API key does not give this variant.

### Before

```rust
use workos::Error;

pub fn kind(error: &Error) -> &'static str {
    match error {
        Error::Api(_) => "api",
        Error::Network(_) => "network",
        Error::Decode(_) => "decode",
        Error::Builder(_) => "builder",
        Error::Crypto(_) => "crypto",
        Error::Jwt(_) => "jwt",
        Error::Session(_) => "session",
        Error::VaultCrypto(_) => "vault",
        Error::Webhook(_) => "webhook",
    }
}
```

### After

```rust
use workos::Error;

pub fn kind(error: &Error) -> &'static str {
    match error {
        Error::Api(_) => "api",
        Error::Network(_) => "network",
        Error::Decode(_) => "decode",
        Error::Builder(_) => "builder",
        Error::Crypto(_) => "crypto",
        Error::Jwt(_) => "jwt",
        Error::Session(_) => "session",
        Error::VaultCrypto(_) => "vault",
        Error::Webhook(_) => "webhook",
        Error::WorkloadIdentity(_) => "workload identity",
    }
}
```

## 7. Dependencies

The SDK requires an exact version of `jsonwebtoken`. That version changes from `=10.3.0` to `=10.4.0`. If your crate also depends on `jsonwebtoken`, make sure that its requirement permits 10.4.0. Cargo cannot select two releases of version 10 for one build.

The SDK now enables the `rt` feature of `tokio`.

The minimum Rust version (1.88) and the names of the crate features (`rustls-tls` and `native-tls`) do not change.

### `reqwest` 0.13 in version 4.0.1

Version 4.0.0 uses `reqwest` 0.12. Version 4.0.1 and later versions use `reqwest` 0.13. This change has two effects.

#### The type that `ReqwestTransport::from_client` takes

`ReqwestTransport::from_client` takes a `reqwest::Client`. From version 4.0.1, that client must come from `reqwest` 0.13. If your crate gives it a client from `reqwest` 0.12, the compiler gives this error:

```text
error[E0308]: mismatched types
...
note: two different versions of crate `reqwest` are being used; two types coming from two different versions of the same crate are different types even if they look the same
```

To correct the error, change the `reqwest` dependency in your `Cargo.toml`.

Before:

```toml
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
```

After:

```toml
reqwest = { version = "0.13", default-features = false, features = ["rustls"] }
```

In `reqwest` 0.13, the `rustls-tls` feature has the name `rustls`, and the `query` and `form` features are not default features. The `rustls-tls` feature of `workos` keeps its name.

If your crate does not call `ReqwestTransport::from_client`, this change does not stop the compilation of your code.

#### The TLS root certificates

The compiler cannot report this change. It applies to the `rustls-tls` feature, which is the default.

Version 4.0.0 uses a bundled copy of the Mozilla root certificates. Version 4.0.1 uses the trust store of the operating system.

On Linux, the system must have CA certificates. If it has none, `Client::new` and the `build` methods of `ClientBuilder` panic. The panic message contains `No CA certificates were loaded from the system`. Some container images, for example `debian:bookworm-slim`, have no CA certificates. Do one of these steps:

- Install the CA certificates in the image. For Debian and Ubuntu:

  ```dockerfile
  RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates
  ```

- Set the `SSL_CERT_FILE` environment variable to the path of a PEM file that contains the root certificates.

## 8. Session Verification

The public names, parameters and return types of `workos::helpers::session` do not change. The values of `SessionState.reason` do not change.

The rules for the access token of a session are different. Version 3.7.0 accepts only the `RS256` algorithm. Version 4.0.0 accepts each algorithm that the JWKS key of the token can verify, for example `ES256`.

In this condition, 3.7.0 gives a valid session and 4.0.0 gives the `invalid_jwt` reason:

- The token has a `crit` header.

In these conditions, 3.7.0 gives the `invalid_jwt` reason and 4.0.0 gives a valid session:

- The token has a different algorithm, for example `ES256` or `RS384`, and its JWKS key can verify it.
- The JWKS has an entry that is not a key object, and the token is a correct `RS256` token. In 3.7.0, one such entry makes each session check fail.

These rules do not change: the `alg` member of a JWKS key must agree with the token, and the `use` member must be `sig`.

## 9. Items That Do Not Change

- **JSON.** The JSON property names and the values of the enum variants do not change.
- **Method names and field names.** Refer to section 1.
- **New enum variants.** The generated enums are `#[non_exhaustive]`. Thus a new variant of a generated enum does not stop the compilation of your code.
- **Other Directory Sync methods.** `list_directories`, `get_directory`, `delete_directory`, `list_groups`, `list_users`, `get_group` and `get_user` do not change.

## Appendix A: Types With a New Name

Each type is in the crate root, for example `workos::SsoTokenResponse`. The two parameter structs at the end of the table are in the module of their resource.

| Type in 3.7.0 | Type in 4.0.0 |
| --- | --- |
| `AuthenticationSSOFailed` | `AuthenticationSsoFailed` |
| `AuthenticationSSOFailedData` | `AuthenticationSsoFailedData` |
| `AuthenticationSSOFailedDataError` | `AuthenticationSsoFailedDataError` |
| `AuthenticationSSOFailedDataSSO` | `AuthenticationSsoFailedDataSso` |
| `AuthenticationSSOStarted` | `AuthenticationSsoStarted` |
| `AuthenticationSSOStartedData` | `AuthenticationSsoStartedData` |
| `AuthenticationSSOStartedDataSSO` | `AuthenticationSsoStartedDataSso` |
| `AuthenticationSSOSucceeded` | `AuthenticationSsoSucceeded` |
| `AuthenticationSSOSucceededData` | `AuthenticationSsoSucceededData` |
| `AuthenticationSSOSucceededDataSSO` | `AuthenticationSsoSucceededDataSso` |
| `AuthenticationSSOTimedOut` | `AuthenticationSsoTimedOut` |
| `AuthenticationSSOTimedOutData` | `AuthenticationSsoTimedOutData` |
| `AuthenticationSSOTimedOutDataError` | `AuthenticationSsoTimedOutDataError` |
| `AuthenticationSSOTimedOutDataSSO` | `AuthenticationSsoTimedOutDataSso` |
| `ConnectionSAMLCertificateRenewalRequired` | `ConnectionSamlCertificateRenewalRequired` |
| `ConnectionSAMLCertificateRenewalRequiredData` | `ConnectionSamlCertificateRenewalRequiredData` |
| `ConnectionSAMLCertificateRenewalRequiredDataCertificate` | `ConnectionSamlCertificateRenewalRequiredDataCertificate` |
| `ConnectionSAMLCertificateRenewalRequiredDataCertificateCertificateType` | `ConnectionSamlCertificateRenewalRequiredDataCertificateCertificateType` |
| `ConnectionSAMLCertificateRenewalRequiredDataConnection` | `ConnectionSamlCertificateRenewalRequiredDataConnection` |
| `ConnectionSAMLCertificateRenewed` | `ConnectionSamlCertificateRenewed` |
| `ConnectionSAMLCertificateRenewedData` | `ConnectionSamlCertificateRenewedData` |
| `ConnectionSAMLCertificateRenewedDataCertificate` | `ConnectionSamlCertificateRenewedDataCertificate` |
| `ConnectionSAMLCertificateRenewedDataCertificateCertificateType` | `ConnectionSamlCertificateRenewedDataCertificateCertificateType` |
| `ConnectionSAMLCertificateRenewedDataConnection` | `ConnectionSamlCertificateRenewedDataConnection` |
| `CreateConnectionSAMLOptions` | `CreateConnectionSamlOptions` |
| `CreateSAMLIdpSigningCertificate` | `CreateSamlIdpSigningCertificate` |
| `InvalidIdpSSOUrlErrorBody` | `InvalidIdpSsoUrlErrorBody` |
| `JWTTemplateResponse` | `JwtTemplateResponse` |
| `MustUseSSOForSelectedOrganizationMessageErrorBody` | `MustUseSsoForSelectedOrganizationMessageErrorBody` |
| `PatchConnectionSAMLOptions` | `PatchConnectionSamlOptions` |
| `SAMLIdpSigningCertificate` | `SamlIdpSigningCertificate` |
| `SAMLIdpSigningCertificateList` | `SamlIdpSigningCertificateList` |
| `SAMLSpEncryptionCertificate` | `SamlSpEncryptionCertificate` |
| `SAMLSpEncryptionCertificateList` | `SamlSpEncryptionCertificateList` |
| `SAMLSpSigningCertificate` | `SamlSpSigningCertificate` |
| `SSOApi` | `SsoApi` |
| `SSOAuthorizeUrlResponse` | `SsoAuthorizeUrlResponse` |
| `SSODeviceAuthorizationRequest` | `SsoDeviceAuthorizationRequest` |
| `SSOGrantType` | `SsoGrantType` |
| `SSOLogoutAuthorizeRequest` | `SsoLogoutAuthorizeRequest` |
| `SSOLogoutAuthorizeResponse` | `SsoLogoutAuthorizeResponse` |
| `SSOProvider` | `SsoProvider` |
| `SSORequiredOAuthErrorBodyWithConnectionIdsListEmail` | `SsoRequiredOAuthErrorBodyWithConnectionIdsListEmail` |
| `SSOTokenResponse` | `SsoTokenResponse` |
| `SSOTokenResponseOAuthToken` | `SsoTokenResponseOAuthToken` |
| `UpdateJWTTemplate` | `UpdateJwtTemplate` |
| `workos::sso::CreateConnectionSAMLIdpSigningCertParams` | `workos::sso::CreateConnectionSamlIdpSigningCertParams` |
| `workos::user_management::UpdateJWTTemplateParams` | `workos::user_management::UpdateJwtTemplateParams` |

## Appendix B: Enum Variants With a New Name

The value of each variant does not change. Enums that have the same changes are in one table.

`ConnectionActivatedDataConnectionType`, `ConnectionDeactivatedDataConnectionType`, `ConnectionDeletedDataConnectionType`, `ConnectionType`, `ConnectionsConnectionType` and `ProfileConnectionType`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `Auth0SAML` | `Auth0Saml` |
| `AzureSAML` | `AzureSaml` |
| `CasSAML` | `CasSaml` |
| `ClassLinkSAML` | `ClassLinkSaml` |
| `CloudflareSAML` | `CloudflareSaml` |
| `CyberArkSAML` | `CyberArkSaml` |
| `DuoSAML` | `DuoSaml` |
| `GenericSAML` | `GenericSaml` |
| `GoogleSAML` | `GoogleSaml` |
| `JumpCloudSAML` | `JumpCloudSaml` |
| `KeycloakSAML` | `KeycloakSaml` |
| `LastPassSAML` | `LastPassSaml` |
| `MiniOrangeSAML` | `MiniOrangeSaml` |
| `NetIqSAML` | `NetIqSaml` |
| `OktaSAML` | `OktaSaml` |
| `OneLoginSAML` | `OneLoginSaml` |
| `OracleSAML` | `OracleSaml` |
| `PingFederateSAML` | `PingFederateSaml` |
| `PingOneSAML` | `PingOneSaml` |
| `RipplingSAML` | `RipplingSaml` |
| `SalesforceSAML` | `SalesforceSaml` |
| `ShibbolethGenericSAML` | `ShibbolethGenericSaml` |
| `ShibbolethSAML` | `ShibbolethSaml` |
| `SimpleSAMLPhpSAML` | `SimpleSamlPhpSaml` |
| `VMwareSAML` | `VMwareSaml` |

`DirectoryType`, `DsyncActivatedDataType` and `DsyncDeletedDataType`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `AzureSCIMV20` | `AzureScimV20` |
| `CyberarkSCIMV20` | `CyberarkScimV20` |
| `GenericSCIMV20` | `GenericScimV20` |
| `JumpCloudSCIMV20` | `JumpCloudScimV20` |
| `OktaSCIMV20` | `OktaScimV20` |
| `OneloginSCIMV20` | `OneloginScimV20` |
| `PingfederateSCIMV20` | `PingfederateScimV20` |
| `RipplingSCIMV20` | `RipplingScimV20` |
| `SailpointSCIMV20` | `SailpointScimV20` |

`CreateWebhookEndpointEvents` and `UpdateWebhookEndpointEvents`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `AuthenticationSSOFailed` | `AuthenticationSsoFailed` |
| `AuthenticationSSOStarted` | `AuthenticationSsoStarted` |
| `AuthenticationSSOSucceeded` | `AuthenticationSsoSucceeded` |
| `AuthenticationSSOTimedOut` | `AuthenticationSsoTimedOut` |
| `ConnectionSAMLCertificateRenewalRequired` | `ConnectionSamlCertificateRenewalRequired` |
| `ConnectionSAMLCertificateRenewed` | `ConnectionSamlCertificateRenewed` |

`AuthenticateResponseAuthenticationMethod`, `GenerateLinkIntent`, `InviteItContactIntents`, `RadarStandaloneAssessRequestAuthMethod`, `SessionCreatedDataAuthMethod`, `SessionRevokedDataAuthMethod` and `UserSessionsAuthMethod`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `SSO` | `Sso` |

`ErrorBodyCode`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `AmbiguousSAMLOptions` | `AmbiguousSamlOptions` |
| `BothSAMLAndOidcOptionsProvided` | `BothSamlAndOidcOptionsProvided` |
| `ConnectionIsNotSAML` | `ConnectionIsNotSaml` |
| `IncompleteSAMLOptions` | `IncompleteSamlOptions` |
| `InvalidIdpSSOUrl` | `InvalidIdpSsoUrl` |
| `SAMLOptionsRequired` | `SamlOptionsRequired` |

`ResourceExportCompletedDataResourceType`, `ResourceExportCreatedDataResourceType`, `ResourceExportDownloadedDataResourceType` and `ResourceExportFailedDataResourceType`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `SCIMLogs` | `ScimLogs` |

`CreateConnectionOidcOptionsTokenAuthenticationMethod` and `PatchConnectionOidcOptionsTokenAuthenticationMethod`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `PrivateKeyJWT` | `PrivateKeyJwt` |

`CreateProtocolOptions` and `PatchProtocolOptions`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `SAML` | `Saml` |

`WidgetSessionTokenScopes`:

| Variant in 3.7.0 | Variant in 4.0.0 |
| --- | --- |
| `WidgetsSSOManage` | `WidgetsSsoManage` |
