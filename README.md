# voff

Remote execution for Vog development. A submitter sends a snapshot to a
worker, tracks the job across disconnects, and retrieves verified results.
Surplex is the working proof of concept. This repository starts with the
requirements learned from using it for builds, reviews and blind evals.

Authorized submitters can stage snapshots, execute standard commands and
collect verified outputs. Workers can also offer brokered Claude, GLM and Codex routes
to submitters with an explicit LLM grant. Provisioning supports submitters
on macOS and Linux and workers on macOS. The [design and acceptance criteria](DESIGN.md)
describe the execution modes and provider qualification.

## Build and test

On a Unix build host with Rust and Cargo:

```sh
cargo test --locked
cargo build --release --locked
```

The package builds a single command, `voff`.
The client uses OpenSSH. A worker running the supplied smoke recipe
needs nono and the macOS system text utilities. Cargo is a build-time dependency.

## Operator commands

| Run on | Command | Purpose |
| --- | --- | --- |
| Worker, as administrator | `sudo voff worker status` | Inspect local jobs across submitters and see where their files use disk space. |
| Worker, as administrator | `sudo voff worker provision` | Create or verify the local `voffworker` account, files and SSH endpoint. |
| Worker, as administrator | `sudo voff worker uninstall` | Choose whether to archive or delete job data, then retire the local worker. |
| Worker, as administrator | `sudo voff worker authorize submitter` | Grant a named submitter access using its public key, optionally until a UTC expiry. |
| Worker, as administrator | `sudo voff worker revoke submitter` | Withdraw one submitter’s access. |
| Worker, as administrator | `sudo voff worker authorize submitter --name NAME --mode llm` | Grant model access to an authorized submitter. Use `revoke` with the same flags to withdraw model access. |
| Submitter | `voff submitter provision` | Set up the submitter identity and refresh the local nono profile. |
| Submitter | `voff submitter share-key` | Send the provisioned name and public key to a worker for approval. |
| Submitter | `voff submitter pair worker` | Save a worker’s address and pin its SSH host key locally. |
| Submitter | `voff status` | List your jobs on the selected worker. `voff jobs` is an alias. |
| Submitter | `voff status JOB_ID` | Inspect one job and its retained execution record. |
| Submitter | `voff stage DIRECTORY --id JOB_ID --topic TEXT --reason TEXT --requested-by NAME` | Upload and verify a snapshot. |
| Submitter | `voff exec JOB_ID --output PATH -- PROGRAM ARG...` | Start a standard job and print its worker receipt. Repeat `--output` for additional files. |
| Submitter | `voff collect JOB_ID --dest DIRECTORY` | Save and verify the declared output files. |
| Submitter | `voff retrieve JOB_ID RELPATH --dest DIRECTORY` | Save one declared file from a completed or cancelled snapshot and verify its SHA-256. |
| Submitter | `voff retrieve JOB_ID RELPATH --diagnostic --dest DIRECTORY` | Copy one declared file for inspection after controller loss. The job outcome stays uncertain. |
| Submitter | `voff clean JOB_ID --digest SHA256` | Remove the worker's workspace and sealed outputs after verified collection. |
| Submitter | `voff cancel JOB_ID` | Stop your staged or running job and print the current receipt. |
| Submitter | `voff discard JOB_ID` | Remove a staged or manually cancelled snapshot and retain its receipt. |
| Submitter | `voff discard JOB_ID --failed` | Permanently remove a failed snapshot’s workspace and uncollected outputs. Keep its receipt and logs. |
| Submitter | `voff discard JOB_ID --incomplete` | Release a successful STANDARD job’s workspace when a required output is missing. Permanently removes the files in that workspace. |
| Submitter | `voff watch [--after CURSOR]` | Read one page of job events for the paired submitter. |
| Submitter | `voff logs JOB_ID` | Read the job’s recent stdout and stderr through the paired worker connection. |
| Submitter | `voff smoke` | Run the full smoke suite on the selected worker. |
| Submitter | `voff smoke lifecycle` | Run the lifecycle check on its own. |
| Submitter | `voff smoke watch` | Check live job activity and recover both a success and a failure on reconnect. |
| Submitter | `voff smoke cancel` | Cancel a running STANDARD job and verify its child stops while a sibling finishes. |
| Submitter | `voff smoke cancel --provider claude` | Test cancellation through a configured LLM broker. Select `claude`, `glm`, or `codex`. |
| Submitter | `voff smoke claude` | Send a small Claude request through the worker broker and verify its response. |
| Submitter | `voff smoke codex` | Qualify the worker’s Codex subscription route with a focused request. |
| Submitter | `voff smoke glm` | Send one request through the Pi/Z.ai broker and verify the response and model. |
| Submitter | `voff smoke isolation` | Check workspace access through the selected worker’s standard launcher. |

With one paired worker, `voff status` and `voff smoke` find its
configuration automatically. With several, select one with
`--host NAME`. Use `--config CLIENT.json` for an external configuration.
The restricted SSH endpoint uses `worker` internally and the controller
starts a detached controller for each accepted execution.

## Stage an eval snapshot

Prepare a directory containing only the regular files intended for the
worker. The transfer includes relative file paths, executable flags,
sizes and SHA-256 hashes. Parent directories are implicit. A snapshot
can contain up to 32,768 files, 32,768 directories and 1 GiB of file
data, with up to 8 MiB of manifest JSON. Each relative path can use up
to 4,096 UTF-8 bytes and 128 components. The submitter streams the files
over the paired SSH connection and the worker verifies them before
reporting `staged`.

Generate a 32-character lowercase hexadecimal job ID and save it in the
stage's transport receipt before uploading. For example, with that ID in
`JOB_ID` and the sealed stage source in `./source`, run:

```sh
voff stage ./source --id "$JOB_ID" --host FGX --topic GROUND-5 \
  --reason "Stage checkpoint inputs" --requested-by vog_eval_iter
voff status "$JOB_ID" --host FGX
```

If the connection drops, check the job's status. `staging` indicates an
active upload and `stage_interrupted` means the worker retained the
reservation for a retry. Retry with the same ID, files and attribution.
The stage command returns a JSON receipt. To remove an unlaunched snapshot, run
`voff discard "$JOB_ID" --host FGX`. A later turn uses a fresh ID.

## Execute and collect

With voff 0.2.0 on the submitter and worker, use
`voff exec "$job" --timing-sensitive -- PROGRAM ARG...` to record
contention during a benchmark. The flag records an observation of the
worker's own jobs. It starts the job without waiting for the machine
to go quiet. External activity, including jobs from other offload tools,
falls outside that observation.

For a marked job, status and watch receipts include `timing_sensitive: true`
and a `timing` object:

| Field | Meaning |
|---|---|
| `admission_wait_ms` | Elapsed time from acceptance to launcher start. |
| `execution_ms` | Elapsed time from launch until the worker observed execution stop. |
| `other_executions_at_start` | Number of other tracked jobs executing at launch, including unmarked jobs. |
| `later_overlap` | Whether another tracked job started during this execution. |

A field is `null` while its result is pending or when the worker lacks
enough evidence. For a run with no observed overlap, look for both a
start count of zero and `later_overlap: false`.

With voff 0.1.46 on the submitter and worker, you can retrieve a single
file when a job exits before writing all its outputs. For example, to
inspect a failed proof-room run:

```sh
voff retrieve "$job" harness/events.jsonl --host "$worker" --dest ./diagnostic
```

This writes `./diagnostic/harness/events.jsonl`. Use a fresh destination
directory, or repeat the command with the same verified destination.
The response identifies the job outcome and the file digest. Full handback
and digest-authorized cleanup still use `voff collect` and `voff clean`.

On an upgraded worker, every authorized submitter can run standard
commands. Existing pairings gain this capability when the administrator
applies the provisioning plan. The default mode runs commands inside
nono with network access blocked. Each job runs in its staged workspace.
For STANDARD and Claude jobs, the submitter saves its resolved profile before
dispatch and sends those exact JSON bytes with the command. The worker
checks the profile against its permission limits before it starts the job.
The receipt's `policy_sha256` identifies the accepted bytes. Retries use the
saved profile even if a newer submitter has a different default.

`voff exec` returns the worker's acceptance receipt. The job continues
on the worker if the submitter disconnects. Use `voff status` or
`voff watch` to learn its outcome. To set a deadline on any STANDARD or LLM
job, pass `--timeout-seconds 7200` for two hours, for example. Omit the
flag or pass `--timeout-seconds none` for unlimited runtime. The duration
starts at launch and is bound to the job ID. On expiry the worker uses
its cancellation mechanism and records `stop_reason: "timeout"`.

The STANDARD default and the Claude LLM profile both use nono's
`homebrew_macos` group. On Apple Silicon this gives jobs read access to
the whole `/opt/homebrew` installation, including tools, libraries and
configuration. Both launchers put `/opt/homebrew/bin` on the search path.
Jobs can use `brew` and installed tools such as `uv` and `rustup`. Only
the worker administrator can install, update or upgrade packages in the
shared prefix. STANDARD jobs run offline. Claude jobs require the LLM
grant and use the configured broker.

To enable this policy, upgrade the submitter and run
`sudo voff worker provision` with `voff` 0.1.26 or later on the worker.
Start a fresh job to pick up the new default.

```sh
voff exec "$JOB_ID" --host FGX --output result.json -- /bin/sh job.sh
voff status "$JOB_ID" --host FGX
voff collect "$JOB_ID" --host FGX --dest ./results
```

To stop a job you submitted, run `voff cancel "$JOB_ID" --host FGX`.
A staged job becomes `cancelled` immediately. For a running job,
`cancelling` means the worker recorded the request. Follow it with
`voff status "$JOB_ID" --host FGX` or resume `voff watch` from your
saved cursor. If completion won the race, the receipt shows `completed`.
After a disconnect you can safely repeat the cancellation.

On macOS, the 0.2.0 worker stops processes in the job's launch session,
including tool children that create a separate process group inside it.
A daemon that creates a new session can survive. On Linux, the controller
stops the launcher's process group.
If the controller cannot verify shutdown or the job's output pipes stay
open after shutdown, the worker reports `uncertain`.

Cancellation retains the job's receipt, logs and workspace. To remove a
manually cancelled snapshot's workspace, run `voff discard "$JOB_ID" --host FGX`.
Apply `sudo voff worker provision` on the worker to enable cancellation
for newly launched jobs. Jobs running under the previous controller
must finish with that controller.

Run the collection command after status reports `completed`. Repeating
the same dispatch after a lost reply returns the existing execution.
Collection reads only the declared regular files. On a worker that
requires collection acknowledgment, `output_sealed_ms` means the worker
saved a stable copy. `collection_verified_ms` means the submitter
confirmed the local copy. After a disconnect, repeat the same collect
command with the same destination. It can verify the files already there
and finish the acknowledgment. If another program has added files to
the destination, such as Finder's `.DS_Store`, collect into a fresh
destination to keep the existing folder intact.
Older workers use `collected_ms` when they
seal files and cannot confirm that the submitter received them.
After verifying the local results, use the **output** manifest digest from collection with
`voff clean "$JOB_ID" --host FGX --digest "$OUTPUT_SHA256"`. The job
receipt remains available.

### Release a failed job’s workspace

A job may exit before writing every declared output. Check its outcome
and logs first. If you want to keep the outputs and the worker has
already sealed them, retry collection and use the returned digest with
`voff clean`.

If you are done investigating and accept losing **all uncollected files**
in the workspace, run:

```sh
voff discard "$JOB_ID" --failed --host FGX
```

For a snapshot you own, `--failed` accepts a completed job with a nonzero
exit or terminating signal. Starting with voff 0.2.1 it also accepts a
job whose worker verified that the workload never started. When an
ordinary runtime deadline stops a job, use `voff retrieve` for individual
declared files. Full collection is unavailable for that outcome. After
verified shutdown and release of the execution lease, use `--failed`
when you accept losing the files that remain in the workspace. A cancelled
proof room is eligible when the worker verified the prover timeout
shutdown, recorded a failed output seal and holds no live execution
lease. Use `voff retrieve` first to save any declared files you still need.
A committed seal requires `voff collect` followed by `voff clean`.
The receipt, watch history and retained logs stay available. After a
lost discard reply, repeat the command with the same ID.

To enable pre-launch recovery, update the submitter and provision the
worker with 0.2.1 or later. Jobs accepted by older workers retain their
existing recovery behavior.

If status shows `not_started`, check `not_started_reason`, correct the
cause and stage the inputs under a fresh job ID to retry. Discard the
original workspace when you are done inspecting it. If status shows
`uncertain`, the workload may have run. Preserve that workspace and
investigate before deciding whether to run the work again. The worker
administrator can locate its workspace and control directory with
`sudo voff worker status`. A dead controller lease alone gives no proof
that a tool child stopped. Keep any inspection copy separate from a
verified handback.

### Inspect a file after controller loss

If `voff status` reports `uncertain` with reason `controller_lease_lost`,
the submitting owner can copy one declared output with voff 0.2.4 or
later on both ends. This example saves the report and its JSON receipt
together in a new private directory.

```sh
evidence=$(mktemp -d)
voff retrieve "$JOB_ID" report.txt --diagnostic --host FGX \
  --dest "$evidence/files" > "$evidence/receipt.json"
```

On success, the receipt names the job, worker and path, records the
SHA-256 of the copied bytes, and carries `diagnostic_copy: true` and
`uncertainty_reason: controller_lease_lost`. A surviving writer may
change the file afterward. If a concurrent write prevents verification,
retry when the file is quiet. Use a fresh destination to capture a later
version. The worker retains the workspace and the original job state.

### Release a successful job with missing outputs

For a STANDARD job that exits zero on a 0.2.3 or newer controller,
`voff collect` reports which declared files exist if any are missing.
Retrieve each file you want to keep into a fresh destination.

Suppose the job produced `report.md` and omitted `result.json`. Save the report first.

```sh
voff retrieve "$JOB_ID" report.md --dest ./saved-report --host FGX
```

Once you have what you need, the submitting owner can release the
workspace. This permanently deletes the files still in that workspace.

```sh
voff discard "$JOB_ID" --incomplete --host FGX
```

The receipt preserves exit code zero and lists the present and absent
paths at disposal. After a lost reply, repeat the same discard command.
Older completed jobs lack the shutdown evidence this operation requires.
You can still retrieve their individual declared files.

If handback reports an unsafe workspace directory, inspect it on the
worker. voff can restore an inactive, identity-matched root to `0700`
when a build added only group or other read/search permissions. Shared
write access requires administrator inspection. Check the job's state,
the workspace identity and ownership, and the contents before restoring
private permissions on that root and retrying handback.

### Provision the pinned Vog build tools on macOS

For GROUND-5 native builds on FGX, run these commands from the voff
checkout in a macOS administrator terminal. The toolchain installer needs
Homebrew opam, Apple Command Line Tools and access to the opam repository
and package sources. The bounded qualification also uses Homebrew Erlang
and GNU coreutils (`gtimeout`).

```sh
./scripts/provision-vog-toolchain --preview
sudo ./scripts/provision-vog-toolchain
sudo ./target/release/voff worker provision
```

Use voff 0.1.32 or later on both ends. The installer builds OCaml 5.3.0,
Dune 3.23.1, bisect_ppx 2.8.3 and ppxlib 0.35.0 directly in
`/opt/voff/toolchains/vog-ocaml-5.3.0/_opam`. Opam runs as the invoking
administrator's unprivileged login. The installer verifies the binaries
and package metadata and seals the tree read-only to worker jobs. Rerun
the same installer to resume an interrupted build.

A fresh STANDARD job receives the following from the default profile:

| Setting | Value |
|---|---|
| `OPAM_SWITCH_PREFIX` | `/opt/voff/toolchains/vog-ocaml-5.3.0/_opam` |
| First two entries in `PATH` | `$OPAM_SWITCH_PREFIX/bin`, then `/Library/Developer/CommandLineTools/usr/bin` |
| `SDKROOT` | `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` |

The Claude, GLM and Codex LLM profiles also grant read access to this exact
switch and the Command Line Tools command, library and SDK directories. A
model job that builds Vog must set its own `PATH`, `OPAM_SWITCH_PREFIX`,
`CAML_LD_LIBRARY_PATH` and `SDKROOT`; the broker launcher does not set them.
The submitter and worker both need builds containing these profile grants.
Version 0.1.39 carries both sides.
| `CAML_LD_LIBRARY_PATH` | `$OPAM_SWITCH_PREFIX/lib/stublibs:$OPAM_SWITCH_PREFIX/lib/ocaml/stublibs` |

For native grading on this FGX route, use the absolute switch `bin`
directory wherever GROUND-5 reads `toolchain_bin`. Worker scripts that
set `TOOLCHAIN` themselves should take it from `OPAM_SWITCH_PREFIX`.
Preserve the job’s remaining PATH so OCaml resolves `cc` and `ld` directly
from the Command Line Tools. Use `/opt/homebrew/bin/python3` when the
grader needs Homebrew Python. For Erlang, the qualification sets
`ERL_ROOTDIR=/opt/homebrew/opt/erlang/lib/erlang` and uses the Homebrew
`erlc` and `erl`. STANDARD keeps the network blocked.

From the paired submitter, run `./scripts/smoke-vog-toolchain`. It builds
and runs a native Dune executable linked to a C stub, checks bisect
instrumentation, and runs a compiled Erlang module under a timeout. The
script reports the measured tool versions and private receipt and verifies
the collected result before cleaning that job.

## Enable Claude on a worker

On the worker, install the Claude Code CLI in a shared location such as
`/opt/homebrew/bin/claude` or `/usr/local/bin/claude` so the worker
account can run it. Then run these commands in your terminal.

```sh
sudo voff worker provision --claude
sudo voff worker authorize submitter --name SUBMITTER_NAME --mode llm
```

On first setup, review the plan and confirm. Provisioning runs
`claude setup-token` as your login user. Sign in with the subscription
you want jobs to use, then paste the setup token at voff’s hidden prompt
and press Return on an empty line.
Voff installs it under `/Library/Application Support/org.voglang.voff/`. Running the command again
reuses the installed token.

For scripted import or rotation, use `--claude-token-file FILE` with the
absolute path of a private, single-link regular file you own, mode 0600
or 0400 with no ACL. The file contains one setup token on one line.
To withdraw one submitter’s model access, run
`sudo voff worker revoke submitter --name SUBMITTER_NAME --mode llm`.

From the submitter, qualify the route with a small live model request:

```sh
voff smoke claude --host FGX
```

The smoke expects `PONG` and records the model reported by Claude.
A full `voff smoke` also exercises Claude when the worker advertises
the route to that submitter. Lifecycle, isolation, watch and the default
STANDARD cancellation check make zero model requests.

For a staged job, specify the provider at dispatch. The job can invoke
the native `claude` CLI from its staged script.

```sh
voff exec "$JOB_ID" --host FGX --mode llm --provider claude \
  --output result.json -- /bin/sh job.sh
```

The job receives a session-specific proxy credential. The nono supervisor
holds the worker token and uses it on the selected Anthropic Messages
route. The usual status, watch, collection, and cleanup commands apply.

Use voff 0.1.28 on the submitter and run `sudo voff worker provision`
with that version on the worker before starting new Claude jobs. The
worker checks the submitted profile against its broker rules before
launch. The rules allow narrower filesystem reads and require the approved
credential source, protected paths, and Anthropic Messages endpoint.
After a lost dispatch reply, repeat the original `voff exec` command
with the same job ID. The receipt identifies the accepted profile by
`policy_sha256`.

## Run an isolated Claude proof room

For a measured run with a prover-time allowance, use voff 0.1.44 on both
ends. Pass `--prover-timeout-seconds` and declare each artifact needed
for adjudication. For example, a two-hour run can use:

```sh
voff exec "$job" --host "$worker" --mode llm --provider claude \
  --proof-room --prover-timeout-seconds 7200 \
  --output room/Proof.lean --output room/REPORT.md --output harness/events.jsonl
```

This clock excludes runtime preparation and Claude/tool initialization.
It covers elapsed time after the worker authorizes prompt delivery,
including model responses and tool calls. Choose one finite clock per
run. The ordinary `--timeout-seconds` clock includes setup.

At prover-time expiry the worker stops the job and verifies shutdown
before sealing the declared files that exist. Use `voff collect` and
digest-verified `voff clean` on that handback. Check the recorded
paths in the collection receipt's `absent` list before grading.
The terminal job retains `stop_reason: "prover_timeout"`. If collection
starts a new seal from the retained workspace, the receipt gives the
recovery start in `prover_outputs_recovery_started_ms` and the seal
confirmation time in `prover_outputs_sealed_ms`. Treat those files as
recovered after cutoff. A failed attempt is recorded separately as
`prover_outputs_seal_failed: true`. A collected proof still needs the
experiment's normal checker, and the trace may end mid-turn.

Starting with voff 0.1.45, the same declarations also support a normal
exit with a report alone. For example, a prover can submit a counterexample
in `room/REPORT.md`. Collection returns the report and the declared native
trace, and lists `room/Proof.lean` in `absent`. Declare
`harness/events.jsonl` when the experiment needs trace evidence. If the
declared trace is missing, collection fails.

Experiments that prohibit access to Claude's own project store can select
`--proof-room` on a Claude LLM job. Provision the worker with voff 0.1.43
or later and authorize the submitter for Claude. Stage the prompt as
`prompt.txt`, proof sources under `room/`, and the pinned toolchain as
`lean-runtime/` or `lean-runtime.tar.gz` at the snapshot root. The room
is the working directory for model tools.

Proof-room Bash calls also default to unlimited runtime. A tool call can
request a positive `timeout_ms` for that command or use zero for unlimited.
The qualification smoke requests five minutes by default. Pass
`--timeout-seconds N` or `--timeout-seconds none` to the smoke script
to choose a different duration or run it without a deadline.

```sh
voff exec "$job" --host "$worker" --mode llm --provider claude \
  --proof-room --output room/Proof.lean
```

Qualify the installed worker before using it for a measured run. Supply
the SHA-256 of the pinned `bin/lean` executable and the runtime archive.

```sh
scripts/smoke-proof-room --host "$worker" --runtime-archive "$archive" \
  --lean-sha256 "$compiler_sha256"
```

The smoke records the receipt directory. Use `scripts/smoke-proof-room
--resume DIR` after interruption or `scripts/smoke-proof-room --verify DIR`
to recheck collected evidence offline.

## Enable GLM through Pi on a worker

Install Pi and Node in a shared location on the Mac worker. Use a Z.ai
Coding Plan key for the worker. Run the provisioning command in a terminal
and enter the key at the hidden prompt after reviewing the plan.

```sh
sudo voff worker provision --glm
```

For a file import or rotation, use `--glm-key-file FILE` with the absolute
path to a single-link regular file you own, mode 0600 or 0400 with no
ACL. Put one key on one line. The existing LLM grant covers configured providers. If
the submitter needs that grant, run
`sudo voff worker authorize submitter --name SUBMITTER_NAME --mode llm`.

From the paired submitter, qualify just this route before using it for
a model stage.

```sh
voff smoke glm --host FGX
voff exec "$JOB_ID" --host FGX --mode llm --provider glm \
  --output result.json -- /bin/sh job.sh
```

Inside the job, use `glm` with Pi arguments. The broker substitutes the
worker key only for Z.ai Coding Plan chat completions. The smoke checks
that the job cannot open the worker key, verifies the model and the
`PONG` response, and cleans the job after collection.

## Enable Codex on a worker

Install the Codex CLI in a shared location on the Mac worker. In a
worker terminal, review the provisioning plan and complete the device
sign-in with the ChatGPT account intended for this worker.

```sh
sudo voff worker provision --codex
```

The worker maintains its own subscription login. The supervisor refreshes
the credential before starting a broker session when needed. The job’s
Codex CLI gets a private workspace home and sends Responses requests to
a loopback endpoint using a substitute bearer. Submitters with the
existing LLM grant can use the route once enrollment succeeds.

Use voff 0.1.36 or later on both ends for Codex system configuration
lookup. On an enrolled worker, rerun `sudo voff worker provision` to
update the controller and reuse the existing subscription login.

From a paired submitter with that grant, run the focused qualification.
For model work, stage a snapshot and select Codex at dispatch.

```sh
voff smoke codex --host FGX
voff exec "$JOB_ID" --host FGX --mode llm --provider codex \
  --output result.json -- /bin/sh job.sh
```

The smoke selects the highest-priority Astra entry in the worker CLI’s
bundled catalog. The receipt records that requested model and the
verified reply. Codex’s completion events do not identify the model
that served the request.

## Check whether a job is active

Run `voff status JOB_ID --host FGX` to inspect one job, or omit the ID to
get the same observations for every job you submitted. Each row includes
an `activity` object. Times ending in `_ms` use milliseconds.

| Field | What it tells you |
|---|---|
| `live` | The worker confirmed the job controller held its execution lease when sampled. |
| `observed_ms` | Worker clock time of that sample, in Unix epoch milliseconds. |
| `elapsed_ms` | Time since execution started, or total execution time once the worker records a finish. |
| `stdout_bytes`, `stderr_bytes` | Bytes observed on each stream. A zero count means the observed stream was empty. |
| `last_output_ms` | Worker clock time when it last captured nonempty output on either stream. A quiet job can hold a live lease for its entire run. |

Unavailable measurements are `null`. With a generated SSH pairing, the
submitter saves successful status queries privately. If a later connection
is refused, times out, or cannot resolve the worker, status can print its
last observation with `stale: true` and exits nonzero. Read `activity.live`
as of the saved observation. The row's `observation_gap_ms` measures time
since the submitter received that status, using the submitter's clock.
`last_contact_ms` records when the submitter last reached the worker in
that query. `last_observation_age_ms` compares the worker sample time to
the submitter's clock, so clock skew can affect it.
Relay and custom SSH configurations can read live activity. Use
`voff watch` after reconnect to recover intervening transitions.

After a direct or nono SSH connection failure for a `.ts.net` worker,
the submitter briefly checks local Tailscale status. The error reports
the local connection state or gives a Terminal command to check it.

## Catch up after a disconnect

Run `voff watch --host FGX` to read up to 64 retained events for your
submitter on that worker. The command returns JSON and exits, including
when the page is empty. Pass the returned cursor to read the next page.

```sh
voff watch --host FGX --after "$cursor"
```

Each event has an opaque `event_id`, a `job_id`, a `kind`, the job
`state`, the worker’s `observed_ms` timestamp, and nullable `exit_code`
and `signal`, along with available job attribution (topic, reason and
requester). A job that exits nonzero is still `completed`. When the
worker records an `uncertain` outcome, status and watch show an
`uncertainty_reason` code and a short diagnostic. The job's exit code
and signal are null because its outcome is unverified. A verified
pre-launch failure produces a terminal `not_started` event with a
`not_started_reason` and null exit code and signal.

Save the event IDs and the next cursor durably with your handling of
the events. If the connection or consumer fails before that save, retry
the last saved cursor and deduplicate by event ID. Each event ID can
also serve as a cursor when checkpointing one event at a time. Drain
pages while `has_more` is true, then poll later with `next_cursor`.
Use a separate cursor for each worker and submitter.

After upgrading a worker, a `baseline` event records the known state of
each existing job when first encountered. A job still running under the
old controller gets its baseline after the old controller finishes or
loses its lease. Historical transitions that predate recording cannot
be reconstructed. A snapshot upload that stops before it publishes a job
receipt can be inspected using `voff status JOB_ID`.

## Inspect the local worker

Run `sudo voff worker status` on the execution host, including a Mac that
also submits jobs to itself. No pairing is required. The report covers
all submitters. An active job holds an execution lease. When the lease
is lost, the worker needs affirmative pre-launch evidence to report
`not_started`. A loss around launch can leave the job `uncertain`.
Staged and finished jobs are inactive and can still occupy disk space.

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
| Submitter name, worker routes, SSH settings and pinned host public keys | `~/.config/voff/` | `XDG_CONFIG_HOME` |
| Job receipts and resume state | `~/.local/state/voff/<worker>/` | `XDG_STATE_HOME` |
| Collected artifacts | `~/.local/share/voff/<worker>/` | `XDG_DATA_HOME` |
| Submitter’s SSH key pair | `~/.ssh/voff/id_ed25519` and `id_ed25519.pub` | Fixed under the user’s home |

Pairing writes the connection files in the worker’s configuration directory.
Starting a job creates its local receipt directory. Collecting the first
verified artifact creates its artifact directory.

### Submit from a nono session

An already paired submitter can use OpenSSH through the nono session's
network proxy. The worker uses its existing authorization and pinned SSH
host key. The launcher grants read access to the **dedicated voff
private key** to processes in the sandbox. That key can authenticate to
every worker where you have enrolled it.

The `voff` binary generates the profile and validates it with the installed
`nono profile validate` command. Run provisioning in a trusted terminal.
On an existing submitter it reuses the saved identity and adds or updates
the nono setup:

```sh
voff submitter provision
```

The plan shows whether provisioning will create or update the commented
`${XDG_CONFIG_HOME:-$HOME/.config}/nono/profiles/voff-workers.jsonc`.
The generated file stays outside version control. With zero pairings it
grants no access to workers or SSH keys. Pairing a worker refreshes the
profile. To inspect the generated rules at any time, open the JSONC file.

In the launcher's `native-agents.jsonc`, add `"voff-workers"` to the beginning of the
existing `extends` list. For example, `"extends": "default"` becomes
`"extends": ["voff-workers", "default"]`. If migrating from the FGX-only
setup, remove its `--extends voff-fgx` and any manually configured
`VOFF_NONO_CLIENT_CONFIG`.
If a launcher still invokes the old `submitter-nono-profile` helper,
remove that invocation. After removing a pairing by hand, rerun
`voff submitter provision` to refresh the profile.

Pairing changes take effect at the next launch. The generated profile
grants access to specific files and tells voff which pairing files are
available. With one worker, `voff status` selects it automatically. With
several, select the worker by name. To qualify FGX in the new session:

```sh
voff status --host FGXV7L97N5-kai
/Users/kai/github.com/voglang/vog_offload/scripts/smoke-claude-resume
```

The second command sends two live Claude requests. It verifies native
session resume across two independently staged jobs.

### Optional socket service

Use the service when the SSH key should stay outside the sandbox.
On the paired submitter, start the service in a trusted terminal as your
ordinary user. From the `vog_offload` checkout with the reviewed
release built, install a copy outside the sandbox's writable directories
for the service. The example uses FGX.

```sh
socket="$HOME/.local/state/voff/run/fgx.sock"
service="$HOME/.local/libexec/voff/voff"
install -d -m 700 "$(dirname "$socket")" "$(dirname "$service")"
install -d -m 700 "$HOME/voff-agent/state" "$HOME/voff-agent/data"
install -m 700 ./target/release/voff "$service"
"$service" submitter serve --host FGXV7L97N5-kai --socket "$socket"
```

Keep that terminal open. In your usual nono launcher, add
`--allow-unix-socket "$socket"` to the existing profile's run arguments
and set `VOFF_SUBMITTER_SOCKET` to the same absolute path for the
sandboxed process. Grant access to the socket file only. Keep its parent
directory, the trusted binary and the submitter's pairing and SSH files
outside the sandbox's writable paths.

Add `--allow "$HOME/voff-agent/state" --allow "$HOME/voff-agent/data"`
to the same launcher for receipts and artifacts. Inside the resulting
session, use the updated client:

```sh
export VOFF_SUBMITTER_SOCKET="$HOME/.local/state/voff/run/fgx.sock"
export XDG_STATE_HOME="$HOME/voff-agent/state" XDG_DATA_HOME="$HOME/voff-agent/data"
voff status --host FGXV7L97N5-kai
/Users/kai/github.com/voglang/vog_offload/scripts/smoke-claude-resume
```

The second command sends two live Claude requests. A pass qualifies
staging, model execution, collection and cleanup through the socket.
Each process with socket access acts as the paired submitter for the
selected worker. Stop the foreground service with Ctrl-C when finished.
The service requires an existing private parent directory and refuses
an occupied socket path. After an abrupt kill, verify that the old
service has exited before removing its stale socket or choosing a new
socket path.

## Run the smoke suite

From a submitter paired with a worker, including a worker submitting
to itself, run:

```sh
voff smoke
```

The suite runs lifecycle, isolation, watch and STANDARD cancellation.
For each configured Claude, GLM or Codex route available to this submitter,
it also runs a live provider check and a separate live cancellation check.
Select one check with `voff smoke lifecycle`, `voff smoke isolation`,
`voff smoke watch`, `voff smoke cancel`, `voff smoke claude`, `voff smoke glm`, or `voff smoke codex`.
With multiple paired workers, add `--host NAME`.

The watch check runs two STANDARD jobs together. One stays quiet and
succeeds. The other emits output and exits nonzero. The check inspects
each job while it runs, reconnects with its saved event cursor, verifies
both exits on replay, and collects and cleans both jobs.

The cancellation check starts two STANDARD jobs. After a child reports
that it is running, the submitter cancels its job and retries over a fresh
connection. The check verifies the cancelled job's logs and the sibling's
output, then discards the cancelled workspace and cleans the sibling.

To check a broker, run `voff smoke cancel --provider claude --host FGX`,
substituting `glm` or `codex` for the other routes. This makes a real
model request. Claude and GLM invoke a shell tool. Codex invokes a local
MCP tool with no arguments that starts the same test child. The child
writes its job ID and readiness time to a
declared file. After cancellation, the submitter retrieves that file
and checks that the child never wrote its delayed second marker. The
sibling must finish, and a reconnect must recover the cancellation.

The isolation check stages two disposable STANDARD jobs. Each job and a
child process read an allowed workspace marker, then attempt reads of a
sibling marker, a synthetic host credential and a private controller
marker. A pass requires permission denials for the protected markers and
verified outputs from both jobs. Provision the worker with voff 0.1.31 or
later to install the synthetic credential used by this check. Both jobs
use the normal STANDARD launcher and its admitted nono profile. The receipt
records the job IDs, outcomes and diagnostics.

On macOS, a local `sandbox initialization failed: Operation not permitted`
can occur when the calling process is already sandboxed. To qualify a
worker, run the check from a paired submitter through the worker endpoint.
If the worker still runs an older controller, apply the provisioning plan
on the worker first. Existing pairings continue to work.

The lifecycle check prints a local receipt path before contacting the worker.
After an interruption, restart it with the same configuration and add
`--resume /absolute/path/to/receipt`. The receipt stays in the configured
state directory and the verified artifacts go in the configured artifact
directory. If a build exited with an error, fix the worker and start a
fresh smoke. Resuming the old receipt reports the recorded build result.

When a watch fixture fails an activity check, the error identifies the job
and shows the expected and observed stdout and stderr byte counts. The
smoke requests bounded stderr for the affected job and saves the diagnostic
in the local receipt. If the connection drops, you can fetch that job’s
output after reconnecting. For example, on the submitter, run:

```sh
voff logs JOB_ID --host RavenBook
```

Each stream retains up to 16 KiB. New jobs retain the most recent bytes.
For jobs captured by an older worker, the available bytes come from the
beginning of the stream. Reprovision the worker with the updated binary
to read either format over the existing pairing.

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
   The command saves the identity and prints the public key path.
   The private key stays on the submitting machine.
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
   The plan groups the configuration details and ends with a summary of
   what approving it will do on this worker.
   On an existing worker, rerun `sudo voff worker provision` to repair
   ownership or modes on its managed home, job state and enrollment
   directories. Review the listed paths and permission changes before
   confirming. Each repair applies to the directory itself.
   If macOS restricts Remote Login to a local access group, the plan shows
   whether `voffworker` needs membership. Confirming adds the worker to that
   group and verifies the grant. You can rerun provisioning to repair a
   missing membership on an existing worker. A complete installation keeps
   its deployed worker executable during the repair.
   The system-wide Remote Login switch is managed in System Settings.
   The worker starts with an empty list of authorized submitter keys.
   Either role can be provisioned first.
3. On the submitter, send a request to this worker. Use its tailnet address
   or `localhost`. The worker's enrollment service accepts requests on TCP
   port 41773 over loopback and its Tailscale interface. Remote enrollment
   requires Tailscale on both machines and tailnet policy permitting this
   connection. On macOS, voff uses the CLI inside
   `/Applications/Tailscale.app`. The worker service account needs access
   to Tailscale status for remote enrollment. SSH job traffic uses its own port.

   ```sh
   voff submitter share-key --address WORKER_ADDRESS
   ```

4. On the worker, review the pending requests and approve the expected
   name and public key fingerprint. Compare against the fingerprint
   shown by the submitter. Add `--expires YYYYMMDDHHMMSSZ` for a grant
   with a UTC expiry. Use `--discard` to clear an unwanted pending request.

   ```sh
   sudo voff worker authorize submitter
   ```

5. On the submitter, pair with the worker. Pairing verifies the worker SSH
   host key and asks the authenticated worker for its name. Self-offload
   reads this Mac’s SSH host public key. For a remote worker, enter its
   MagicDNS name or Tailscale node IP. The submitter identifies the peer
   using Tailscale, asks its enrollment service for the SSH host public
   key, then checks that key during the SSH connection. Review the worker
   name, address and fingerprint before saving.

   For an address outside this lookup or a worker with an older enrollment
   service, `--host-key FILE` accepts an independently verified copy of
   the worker’s Ed25519 host public key. To enable automatic lookup on an
   existing worker, rerun `sudo voff worker provision` with the updated
   binary.

   ```sh
   voff submitter pair worker --address WORKER_ADDRESS
   voff status --host WORKER_NAME
   ```

Repeat steps 3–5 for each new submitter–worker pair, including self-offload.

### Upgrade a worker to 0.1.38

Use the 0.1.38 release binary to preview and apply the upgrade on the worker.
The provisioning plan includes **Replace controller** for a 0.1.36 or
0.1.37 installation.

```sh
./target/release/voff worker provision --preview
sudo ./target/release/voff worker provision
```

New executions use bounded broker checks that leave other jobs responsive and
wait for same-group descendants before recording completion. The upgraded
controller can resume interrupted cleanup and accept explicit disposal of
failed snapshots. Already-running jobs finish with their original controllers.

### Upgrade a worker to 0.1.39 for Vog builds in LLM jobs

Build 0.1.39 on both the submitter and worker. On the worker, preview and apply
the provisioning plan to install the new permission limits:

```sh
./target/release/voff worker provision --preview
sudo ./target/release/voff worker provision
```

New LLM jobs then receive the switch and Command Line Tools read grants.
Existing jobs keep their pinned profiles and original permission limits.

### Uninstall a worker

On the worker Mac, use the CLI for the installed layout to preview retirement.

```sh
./target/release/voff worker uninstall --preview
```

Run `sudo ./target/release/voff worker uninstall` to choose what happens to
the worker’s job data and generated home directories. Press Return to select
**Archive**, choose a folder, and review the full destination before confirming. The default folder is
`~/voff-archive` in the home of the person who invoked sudo. The private
`.tar.gz` file belongs to that person and contains the worker’s job records,
logs, workspace outputs, and retained `Library` and `.config` directories
from the dedicated worker home. Each archive name identifies the worker and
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
rerun the same uninstaller to review the work still pending.

Before retirement, check jobs with `sudo voff worker status` on a current
worker or `voff status --host NAME` from each paired submitter of a legacy
worker. Let active jobs finish and investigate jobs with an uncertain outcome.
On an idle worker, the uninstall plan identifies recognized macOS background
services running as the dedicated worker user. After confirmation, voff
stops enrollment and retires the verified user launchd domain before removing
the account. An unknown process or job that might still be running blocks
retirement.

### Clean reinstall from 0.1.12 on Mac4 and Mac2

Keep a separately named 0.1.12 binary on each Mac. Use the worker's
installed layout to choose the uninstaller. A worker under
`/Library/VogOffload/` uses the old binary throughout retirement.
Version 0.1.13 provisions a fresh installation under
`/Library/Application Support/org.voglang.voff/` and worker data under
`/private/var/db/voff/`.

1. On Mac4, use 0.1.12 to check worker status, preview uninstall and
   uninstall with **Archive**. Record the archive location. Provision
   Mac4 with 0.1.13 and enroll a new Claude credential if it needs one.
2. On Mac2, preserve the old submitter's SSH identity, pairings, receipts
   and artifacts, including custom paths named in its client configuration.
   The old default directories are named `vog-offload`. Provision the
   new submitter, share its public key with Mac4, authorize it on Mac4
   and pair Mac4 from Mac2.
3. Require a passing remote smoke before retiring Mac2's worker. Use
   0.1.12 to preview and archive that installation. Provision the new
   worker, authorize the same new Mac2 submitter, pair locally, and run
   its smoke. Grant LLM access and qualify Claude on each worker that
   will run model jobs.

### Revoke a lost or retired submitter

Run `sudo voff worker revoke submitter --name mac1` on each worker
that authorized mac1. Each worker owns its grants. An offline worker
retains its last grant until the administrator revokes it or it expires.
Revocation affects new requests. Previously accepted jobs can finish
and their receipts remain available.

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
voff status --host FGX
voff smoke --host FGX
```

Keep the emitted receipt outside the checkout alongside the isolation
check results. Record the installed binary digest, effective worker
account and policy revision with those results so a later operator can
identify the installation that passed.

The executable lifecycle smoke uses built-in synthetic inputs, target and
output. Keep access to the endpoint restricted during qualification.
