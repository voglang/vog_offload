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

| Run on | Command | Purpose |
| --- | --- | --- |
| Worker, as administrator | `sudo voff worker status` | Inspect local jobs across submitters and see where their files use disk space. |
| Worker, as administrator | `sudo voff worker provision` | Create or verify the local `voffworker` account, files and SSH endpoint. |
| Worker, as administrator | `sudo voff worker uninstall` | Choose whether to archive or delete job data, then retire the local worker. |
| Worker, as administrator | `sudo voff worker authorize submitter` | Grant a named submitter access using its public key, optionally until a UTC expiry. |
| Worker, as administrator | `sudo voff worker revoke submitter` | Withdraw one submitter’s access. |
| Submitter | `voff submitter provision` | Create or verify this machine’s submitter name and SSH key pair. |
| Submitter | `voff submitter pair worker` | Save a worker’s address and pin its SSH host key locally. |
| Submitter | `voff status` | List your jobs on the selected worker. `voff jobs` is an alias. |
| Submitter | `voff status JOB_ID` | Inspect one job and its retained execution record. |
| Submitter | `voff smoke lifecycle` | Run two synthetic builds and verify interruption recovery, collection and cleanup. |

With one paired worker, `voff status` and `voff status JOB_ID` find
its configuration automatically. With several, select one with
`--host NAME`. Use `--config CLIENT.json` for an external configuration.
The lifecycle smoke takes both `--host NAME` and `--config CLIENT.json`.
The restricted SSH endpoint uses `worker` internally and the controller
starts `execute` for an accepted job. General workload submission and
submitter cancellation are planned.

## Inspect the local worker

Run `sudo voff worker status` on the execution host, including a Mac that
also submits jobs to itself. No pairing is required. The report covers
all submitters. An active job holds an execution lease. A running
receipt without a live lease appears as uncertain. Staged and finished
jobs are inactive and can still occupy disk space.

Use the control and workspace paths to locate receipts, logs and job
files. Sizes are allocated KiB at the time of the scan. A cleaned job
can still have a receipt and logs after its workspace is removed.
The worker installation has a separate disk total.

## Submitter files

Submitter files use the following default locations on macOS and Linux.
To choose a different base, set its XDG variable to an absolute path
under directories you trust.
An empty or relative value uses the default.

| Files | Default location | Base override |
| --- | --- | --- |
| Submitter name, worker routes, SSH settings and pinned host public keys | `~/.config/vog-offload/` | `XDG_CONFIG_HOME` |
| Job receipts and resume state | `~/.local/state/vog-offload/<worker>/` | `XDG_STATE_HOME` |
| Collected artifacts | `~/.local/share/vog-offload/<worker>/` | `XDG_DATA_HOME` |
| Submitter’s SSH key pair | `~/.ssh/vog-offload/id_ed25519` and `id_ed25519.pub` | Fixed under the user’s home |

Pairing writes the connection files in the worker’s configuration directory.
Starting a job creates its local receipt directory. Collecting the first
verified artifact creates its artifact directory.

## Run the lifecycle smoke

From a submitter paired with a worker, including a worker submitting
to itself, run:

```sh
voff smoke lifecycle --host lab --config /absolute/path/client.json
```

The command prints a local receipt path before contacting the worker.
After an interruption, restart it with the same configuration and add
`--resume /absolute/path/to/receipt`. The receipt stays in the configured
state directory and the verified artifacts go in the configured artifact
directory.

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
  "artifact_dir": "/absolute/private/submitter-artifacts",
  "hosts": {
    "lab": {
      "ssh_alias": "example-worker",
      "worker": "lab-worker",
      "account": "example-service-account"
    }
  }
}
```

### Provision machines and pair a submitter with a worker

Run each provisioning command on the machine that will perform that role.
For self-offload these are two accounts on the same Mac. Build with
`cargo build --locked --release` and use the resulting
`./target/release/voff` for the commands below, or use an installed
copy on your path.

1. On each submitting machine, run `voff submitter provision`.
   Press Return to accept the local hostname or supply `--name mac1`.
   The command prints the public key path. Give this public key and the
   submitter name to the worker administrator. Keep the private key on
   its machine.
2. On each worker Mac, run `sudo voff worker provision`. Press Return to
   accept the local hostname or use `--name` to choose a worker name.
   Without a terminal, the first run defaults to the local hostname.
   The installer finds nono in the standard Homebrew locations and shows
   the selected path in the plan. On a first run with nono installed
   there, the only questions are the worker name and whether to apply
   the plan. If nono is missing, install it with `brew install nono`
   or see the [nono installation guide](https://nono.sh/docs/cli/getting_started/installation).
   For a custom installation, enter its path when prompted or pass
   `--nono /absolute/path/to/nono`. Reruns use the saved name and the
   worker’s installed copy of nono. The standard sandbox policy is bundled.
   Run `voff worker provision --preview` as your regular user to see the plan.
   If macOS restricts Remote Login to a local access group, the plan shows
   whether `voffworker` needs membership. Confirming adds the worker to that
   group and verifies the grant. You can rerun provisioning to repair a
   missing membership on an existing worker. A complete installation keeps
   its deployed worker executable during the repair.
   The system-wide Remote Login switch is managed in System Settings.
   The worker starts with an empty list of authorized submitter keys.
   Either role can be provisioned first.
3. As an administrator on the worker, authorize each submitter separately.
   On a Mac provisioned for both roles, use the saved submitter identity:

   ```sh
   sudo voff worker authorize submitter
   ```

   Accept the suggested submitter name to use its dedicated public key from
   `~/.ssh/vog-offload/id_ed25519.pub` under your login account.

   To authorize this submitter on a remote worker, run the following on
   the submitter with the worker’s **administrator SSH alias**. The command
   sends the public key over SSH and shows the grant for confirmation.
   The administrative connection requires noninteractive sudo on the worker.

   ```sh
   voff worker authorize submitter --admin-host worker-admin
   ```

   Alternatively, give the worker administrator the saved submitter name
   and a copy of its `.pub` file. On the worker, the administrator runs:

   ```sh
   sudo voff worker authorize submitter --name mac2 --public-key /path/to/mac2.pub
   ```

   To give a grant an expiry, supply `--expires YYYYMMDDHHMMSSZ` in UTC.
   Review the public key fingerprint in the plan before confirming.
4. On each submitter run `voff submitter pair worker` and enter the
   worker’s address, such as its MagicDNS name. Pairing pins the worker’s
   Ed25519 SSH host key, connects with the submitter key
   and asks the worker for its provisioned name. Review the name and
   address together before saving. Discovery also runs during `--preview`.
   For self-offload, pairing uses `/etc/ssh/ssh_host_ed25519_key.pub`
   automatically when the address is loopback or resolves entirely to
   addresses on this machine. This also works with the machine’s MagicDNS
   name. For another worker, supply a verified copy of **that worker’s**
   host public key.
   To prepare a pairing offline or before authorization, supply the known
   worker name with `--worker NAME`. After authorization, run
   `voff status --host NAME` to verify access.

### Uninstall a worker or switch from `vogworker` to `voffworker`

On the worker Mac, use the current CLI to inspect what will be removed:

```sh
./target/release/voff worker uninstall --preview
```

Run `sudo ./target/release/voff worker uninstall` to choose what happens to
the jobs. Press Return to select **Archive**, choose a folder, and review
the full destination before confirming. The default folder is
`~/voff-archive` in the home of the person who invoked sudo. The private
`.tar.gz` file belongs to that person and contains the worker’s job records,
logs and workspace outputs. Each archive name identifies the worker and
the time of retirement.

Use `--archive-dir PATH` to choose the archive folder in advance. Its parent
must exist. The destination filesystem must support private file permissions
and hard links. If export fails, voff preserves the staged jobs. You can
retry with another archive folder after reviewing the revised plan.
Use `--delete-data` to select permanent deletion. Review the paths in
the plan and type `DELETE` to confirm. The worker removes its job data
in place. If deletion is interrupted, rerun uninstall to finish it.
Cancel or leave the final confirmation blank to exit.

Uninstall also retires the worker account, SSH access and installed
tools. A Mac that also submits jobs keeps its submitter identity,
pairings and collected artifacts. If an uninstall was interrupted,
rerun the command to review the work still pending. A retirement begun
by an older version offers the same archive-or-delete choice.

Before retirement, check jobs with `sudo voff worker status` on a current
worker or `voff status --host NAME` from each paired submitter of a legacy
worker. Let active jobs finish. Uninstall requires all processes with the
worker's real or effective UID to exit and all live execution leases to clear.
If it reports a busy account, use the UID shown in the plan with `pgrep -U UID`
and `pgrep -u UID`. If only the per-user daemon remains, verify that the UID
belongs to the dedicated worker account and that no jobs are active, then run
`sudo launchctl bootout user/UID` with that UID. This stops services for that
account.

For a worker previously provisioned as `vogworker`, including the
single-submitter prototype, use the uninstall plan above to retire it. Then
run `sudo ./target/release/voff worker provision` to create `voffworker`
and authorize the submitter keys for the new installation.
Pairing now uses SSH account `voffworker`.

If a submitter saved a pairing whose `ssh_config` contains `User vogworker`,
find it at `~/.config/vog-offload/<worker>/` or
`$XDG_CONFIG_HOME/vog-offload/<worker>/`. Move only `client.json`,
`ssh_config`, and `known_hosts` into a new private backup directory. Keep
the worker directory and its other contents in place, since overlapping XDG
bases can put receipts and artifacts there too. Once the worker authorizes
the submitter key, run `voff submitter pair worker`. If you never saved a
pairing, no backup is needed.

### Revoke a lost or retired submitter

On one worker, run `sudo voff worker revoke submitter --name mac1`. To
update several workers from an administrator’s machine, give the command
the SSH aliases for their **administrative accounts**:

```sh
voff worker revoke submitter --name mac1 \
  --admin-host worker-a-admin --admin-host worker-b-admin --admin-host worker-c-admin
```

The same host selection works for authorization. The administrative
routes need verified host keys and permission to run the installed
worker administration command through noninteractive sudo. Each worker
owns its own grants. Review the per-worker plan and confirm once.
Retry any worker reported pending or unverified. An offline worker
retains its last applied grant until it receives the revocation or the
grant expires. Revocation affects new requests. Jobs already accepted
can finish, their receipts remain, and Mac2’s access is independent.

Keep a backup of the worker’s access records alongside its job state.
The worker reserves each submitter name for its original key, including
after revocation, so another key cannot inherit existing job receipts.
Give a replacement machine with a fresh key a new submitter name.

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
