# workos-workload-identity-github-actions

GitHub Actions identity token provider for [WorkOS](https://workos.com) workload identity federation. Use it with the [`workos`](https://crates.io/crates/workos) crate to call the WorkOS API from GitHub Actions without a stored API key.

```bash
cargo add workos workos-workload-identity-github-actions
```

```rust
use workos::{Client, WorkloadIdentityCredentials};
use workos_workload_identity_github_actions::github_actions;

let credentials = WorkloadIdentityCredentials::builder()
    .client_id("client_01...")
    .environment_id("environment_01...")
    .identity_token_provider(github_actions())
    .build()?;

let client = Client::builder().credentials(credentials).try_build()?;
```

The provider takes no audience. The SDK makes the audience of the client, `urn:workos:client:<client_id>`, from the client ID and passes it to the provider. The provider requests the identity token for that audience.

The workflow or job needs `permissions: id-token: write`. Choose the TLS backend with the `rustls-tls` (default) or `native-tls` feature, as in `workos`.

See the [Workload Identity section of the `workos` README](https://github.com/workos/workos-rust#workload-identity) for the full guide.

## License

MIT.
