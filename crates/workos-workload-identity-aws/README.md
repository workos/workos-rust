# workos-workload-identity-aws

AWS identity token provider for [WorkOS](https://workos.com) workload identity federation. Use it with the [`workos`](https://crates.io/crates/workos) crate to call the WorkOS API from AWS without a stored API key.

```bash
cargo add workos workos-workload-identity-aws
```

```rust
use workos::{Client, WorkloadIdentityCredentials};
use workos_workload_identity_aws::aws_sts;

let credentials = WorkloadIdentityCredentials::builder()
    .client_id("client_01...")
    .token_url("https://<your token endpoint>/oauth2/token")
    .environment_id("environment_01...")
    .identity_token_provider(aws_sts("urn:workos:client:client_01...", Some("us-east-1")).await?)
    .build()?;

let client = Client::builder().credentials(credentials).try_build()?;
```

The argument is the audience the identity token is requested with. Pass the audience of the client, `urn:workos:client:<client_id>`, which WorkOS sets from the client ID. WorkOS refuses a token for any other audience, and that includes `https://api.workos.com`.

The token comes from `sts:GetWebIdentityToken`, called with the AWS SDK's default credential chain on a regional STS endpoint. The AWS account needs outbound web identity federation enabled.

Each call to the provider makes one request to STS, with a 10-second limit on connecting and a 10-second limit on the whole request. The AWS SDK's own retries are off for this client: `workos` retries a failed call as part of the token exchange.

See the [Workload Identity section of the `workos` README](https://github.com/workos/workos-rust#workload-identity) for the full guide.

## License

MIT.
