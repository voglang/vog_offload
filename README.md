# vog_offload

Remote execution for Vog development. A submitter sends a snapshot to a
worker, tracks the job across disconnects, and retrieves verified results.
Surplex is the working proof of concept. This repository starts with the
requirements learned from using it for builds, reviews and blind evals.

The first Rust implementation exercises the lifecycle of two synthetic
builds. General workload submission, provider smokes and provisioning
belong to later work. The [design and acceptance criteria](DESIGN.md)
describe the intended service.

## Build and test

On a Unix build host with Rust and Cargo:

```sh
cargo test --locked
cargo build --release --locked
```

The installed binary is `vog-offload`. The client uses OpenSSH. A
worker running the supplied smoke recipe needs nono, make and the
system text utilities. Cargo is a build-time dependency.

## Run the lifecycle smoke

From a machine with a provisioned route, including a worker submitting
to itself, run:

```sh
vog-offload smoke lifecycle --host lab --config /absolute/path/client.json
```

The command prints a local receipt path before contacting the worker.
After an interruption, restart it with the same configuration and add
`--resume /absolute/path/to/receipt`. Keep this receipt and its collected
artifacts in the submitter's private state directory.

The first build produces known bytes from its staged input. The sibling
fixture waits for a release marker so the smoke can observe it running
when the first workspace is cleaned. Its bounded wait is specific to
this short qualification exercise. A late resume may therefore report
a genuine sibling timeout; the original receipts remain inspectable.

A fresh client can list the submitter's jobs or inspect one job using
the same route:

```sh
vog-offload jobs --host lab --config /absolute/path/client.json
vog-offload status JOB_ID --host lab --config /absolute/path/client.json
```

For example, a client configuration can name a logical worker, its SSH
alias, and the worker and account identities expected in its replies:

```json
{
  "state_dir": "/absolute/private/submitter-state",
  "hosts": {
    "lab": {
      "ssh_alias": "example-worker",
      "worker": "lab-worker",
      "account": "example-service-account"
    }
  }
}
```

### Worker provisioning preview

The following are administrator prerequisites for the standalone smoke.

1. Provision the dedicated unprivileged worker account and private state
   root. Install the binary, the launcher and the execution policy where
   the workload cannot modify them. Store the real configuration outside
   the repository.
2. Bind a restricted SSH credential to a fixed command invoking
   `/absolute/path/vog-offload worker /absolute/path/worker.json`.
   Bind the authenticated submitter name in that configuration to the
   credential. Use a verified host key and disable forwarding and PTYs.
   The remote command requested by the client is `vog-offload-worker`.
3. Configure an administrator-owned launcher for the fixed recipe. It
   receives the absolute job workspace as its only argument. It should
   exec [lifecycle-nono](scripts/lifecycle-nono) with the installed nono
   path, the approved external profile path and that workspace. Grant the
   recipe access to its tools and its own workspace. Keep SSH credentials,
   policy files, control records and other workspaces outside writable
   job data. Qualify these effective permissions on the deployment.

Example worker configuration with illustrative values:

```json
{
  "state_dir": "/absolute/private/worker-state",
  "worker": "lab-worker",
  "account": "example-service-account",
  "submitter": "example-operator",
  "launcher": "/absolute/admin-owned/lifecycle-launcher"
}
```

### Qualify FGX self-offload

Review the installation from both sides of the SSH connection.

- On the worker, verify that the service account cannot replace the
  installed binary, launcher, profile, worker configuration or SSH
  authorization rule. Inspect their containing directories as well as
  the files. The worker's configuration loader checks the account and
  some file modes. An administrator verifies effective ownership and
  permissions across the installation.
- From the submitter account on FGX, use the dedicated SSH identity and
  the independently verified host key. Keep the submitter credential
  outside the service account. Confirm that this credential is bound
  to the fixed worker endpoint and that forwarding and PTYs are disabled.
- Qualify the installed recipe policy with disposable canary files. From
  inside the same per-job sandbox, verify that the job can read and
  write its own workspace, and that attempts to read a private sibling
  canary or modify a control-directory canary fail. Verify the canary
  contents afterwards. Use a synthetic private file for the owner-home
  read check.

With the FGX client configuration in place, run the following on FGX
as the submitter. Use the same host entry for both commands.

```sh
vog-offload jobs --host FGX --config "$client_config"
vog-offload smoke lifecycle --host FGX --config "$client_config"
```

Keep the emitted receipt outside the checkout alongside the isolation
check results. Record the installed binary digest, effective worker
account and policy revision with those results so a later operator can
identify the installation that passed.

This milestone handles only the built-in synthetic inputs, target and
output. Keep access to the endpoint restricted during qualification.
