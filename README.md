# vog_offload

Remote execution for Vog development. A submitter sends a snapshot to a
worker, tracks the job across disconnects, and retrieves verified results.
Surplex is the working proof of concept. This repository starts with the
requirements learned from using it for builds, reviews and blind evals.

The first Rust implementation exercises the lifecycle of two synthetic
builds. Provisioning supports submitters on macOS and Linux and workers
on macOS. General workload submission and provider smokes belong to
later work. The [design and acceptance criteria](DESIGN.md) describe
the intended service.

## Build and test

On a Unix build host with Rust and Cargo:

```sh
cargo test --locked
cargo build --release --locked
```

Use `voff` in the terminal. The existing `vog-offload` name also works.
The client uses OpenSSH. A worker running the supplied smoke recipe
needs nono, make and the system text utilities. Cargo is a build-time dependency.

## Operator commands

| Command | Purpose |
| --- | --- |
| `voff provision submitter` | Prepare the current user's credential, SSH route and client configuration for a worker. |
| `voff provision worker` | Show the administrator the account, files and SSH access to be installed, then ask for confirmation. |
| `voff status` | List your jobs on the selected worker. `voff jobs` is an alias. |
| `voff status JOB_ID` | Inspect one job and its retained execution record. |
| `voff smoke lifecycle` | Run two synthetic builds and verify interruption recovery, collection and cleanup. |

With one provisioned worker, `voff status` and `voff status JOB_ID` find
its configuration automatically. With several, select one with
`--host NAME`. Use `--config CLIENT.json` for an external configuration.
The lifecycle smoke takes both `--host NAME` and `--config CLIENT.json`.
The restricted SSH endpoint uses `worker` internally and the controller
starts `execute` for an accepted job. General workload submission and
submitter cancellation are planned.

## Run the lifecycle smoke

From a machine with a provisioned route, including a worker submitting
to itself, run:

```sh
voff smoke lifecycle --host lab --config /absolute/path/client.json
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
voff status --host lab --config /absolute/path/client.json
voff status JOB_ID --host lab --config /absolute/path/client.json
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

Run submitter setup on the submitting machine and worker setup on the macOS
execution host. For self-offload these are two accounts on the same Mac. Build with
`cargo build --locked --release` and use the resulting
`./target/release/voff` for the commands below, or use an installed
copy on your path.

1. Run `voff provision submitter` as the user who will submit jobs.
   The first question names the submitting machine. Press Return to use
   its local hostname for a new route, or enter the name you want to see
   on job receipts. Passing `--name NAME` answers this question.
   When you rerun setup and press Return, an existing route keeps its
   registered submitter name.
   Next, enter the destination worker name and its SSH address. You can use
   a MagicDNS name for a tailnet worker or a loopback address for this Mac. For a remote
   address, provide the path to its independently verified Ed25519 SSH
   host public key.
   After confirmation, the command creates a dedicated SSH identity and
   prints the public key path for the worker administrator.
2. On the worker Mac, run `sudo voff provision worker`. Use the worker
   and submitter names from step 1. Supply the local paths to the
   submitter’s public key, the approved lifecycle profile and the nono
   executable. Review the plan and confirm with `y` to apply it.
   This first worker configuration binds one authenticated submitter.
3. Check the reported Remote Login prerequisites and qualify the effective
   policy as described below. Use the generated client configuration for
   the first `voff status` and `voff smoke lifecycle` requests.

In both commands, `--name` names the role being provisioned. A submitter
can use `--name laptop --worker FGX`, and the worker administrator can
use `--name FGX --submitter laptop`.

Either command accepts flags for any answers you already know. For example,
`voff provision submitter --worker FGX --preview` asks for the missing
route details and prints the plan. Supplying every required value skips
the setup questions. Applying changes still requires confirmation.
For a noninteractive preview, supply the required values as flags.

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
voff status --host FGX --config "$client_config"
voff smoke lifecycle --host FGX --config "$client_config"
```

Keep the emitted receipt outside the checkout alongside the isolation
check results. Record the installed binary digest, effective worker
account and policy revision with those results so a later operator can
identify the installation that passed.

This milestone handles only the built-in synthetic inputs, target and
output. Keep access to the endpoint restricted during qualification.
