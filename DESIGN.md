# Remote jobs for Vog development

## First release

The submitter chooses a known worker. An operator sends a build to FGX,
closes the laptop after dispatch, and returns in a fresh session to find
the job by its submitter, topic and reason. The operator verifies the
declared output and cleans up that job. The build runs once. Throughout
the exercise a second operator can use FGX and keep their job private.

A machine can serve as submitter, worker, or both. In v1 a submitter
can select its own machine as the named worker. Self-offload uses the
configured worker entry point, authenticates the submitter, and runs
under the dedicated worker account and the same per-job isolation policy.
The submitter stages a snapshot and collects verified outputs even when
both roles share a filesystem.

Delivering that workflow requires attribution, durable job identity and
reconnectable execution, per-job isolation, verified collection, external
deployment configuration, one repeatable setup path, and a smoke command
that can check the whole worker or a selected capability. The first release
records observed contention so benchmark owners can judge their timings.
Rust is the preferred language for the first lifecycle smoke.

The submitter makes the placement decision, so fleet scheduling,
autoscaling and event-triggered launches are deferred. `vog_eval_iter`
owns workflow orchestration, including arm order, model prompts, grading
and operator alerts. It uses the same job lifecycle as an ordinary build.

## Configuration and ownership

### Product name and installation paths

Use `voff` for the product, command, package, and tool-specific directory
names. The macOS identifier is `org.voglang.voff`. Its machine-wide
support directory is `/Library/Application Support/org.voglang.voff/`,
and its enrollment daemon label is `org.voglang.voff.enrollment`. The
daemon plist lives in `/Library/LaunchDaemons/`. The worker SSH rule is
`/private/etc/ssh/sshd_config.d/000-voff.conf`. Worker administration uses
`/Library/.voff.lock` and records pending uninstall in `/Library/.voff-retiring`.
The worker data directory is `/private/var/db/voff/`. The service
account is `voffworker`. Submitter XDG directories use
`voff/` and the dedicated SSH identity lives under `~/.ssh/voff/`.

Version 0.1.12 used `/Library/VogOffload/` and
`/private/var/db/vog-offload/`. Mac4 and Mac2 use a clean reinstall.
Retire each old worker with its matching uninstaller and archive job
records before provisioning the replacement. Preserve the old submitter
files separately, enroll fresh worker credentials where needed and verify
remote execution on Mac4 before replacing the worker on Mac2.

### Configuration boundaries

Version the wire protocol, field definitions, validation and synthetic
fixtures with the implementation. Put each deployment's inventory, SSH
aliases, allowed modes, worker permission limits, toolchain
locations and broker routes in externally managed configuration. The
submitter owns its inventory, selects the job mode and supplies the
resolved nono profile for each dispatch. The worker
administrator controls access to host paths, toolchains and credentials.
SSH keys and provider tokens stay with SSH and the credential broker.
Submitters use the XDG configuration base for route settings, the state
base for job history and resume records, and the data base for collected
artifacts. Pairing records these locations. The client creates the state
directory when it needs a receipt and the data directory on collection.
The submitter SSH key pair lives under `~/.ssh/voff/`.
Before the 0.2.x line, layout changes may require provisioning a fresh
identity and routes. A deployment may manage its configuration in a separate
private repository. A checkout must work in tests with temporary fixtures.

### Submitting from inside nono

For direct submission, the operator gives the sandbox read access to a
worker's pairing and the submitter's dedicated SSH key. The submitter
runs OpenSSH with the paired host key and opens the SSH connection
through the current nono session's authenticated HTTP CONNECT proxy.
The submitter binary derives `voff-workers.jsonc` from local pairings
during provisioning and refreshes it when pairing a worker.
Each pairing contributes the three pairing files, the worker's state
and artifact directories, and its SSH destination. The sandbox uses the
generated list of client configuration paths to resolve `--host` without
listing the submitter's private configuration directory. The generated
file belongs to the submitter and stays outside the checkout. A running
sandbox keeps its original grants until the operator starts a fresh session.
Job staging and artifact collection use the same worker protocol as a
terminal submission.
Each SSH connection is opened on demand, so the worker can come online
after the sandbox starts.

The key grant is a trust decision about the whole submitter sandbox.
Processes there can read the private key and, if they retain it,
authenticate wherever that key is authorized until it is revoked.
For a session that should only receive access to one worker while the
key stays private, use the socket service below.

The submitter operator can delegate access to one paired worker through
a local Unix socket. The operator starts a foreground service under the
paired account and chooses the worker at startup. The service holds the
SSH route and opens connections to the worker's forced command. The
sandbox receives access to the socket and private space for its evidence.
Snapshot reads and artifact writes happen in the calling sandbox.

Access to the socket delegates the paired submitter's job privileges on
that worker, including viewing its jobs, cleaning its outputs, and using
a paid provider when its LLM grant is active. A separate submitter identity
is appropriate when these privileges need a separate revocation boundary.
The operator keeps the service executable, pairing files and SSH credentials
outside the sandbox's writable directories. Stopping the service ends
access to future requests. Existing worker jobs retain their lifecycles.

## Identifying jobs on a shared worker

An operator listing active jobs should be able to answer four questions
without opening any job files.

| Field | Meaning | Example |
| --- | --- | --- |
| Submitted by | Identity the worker authenticated when it accepted the job. A deployment can give the identity a readable display name. | `build-service` |
| Requested by | Human, team or workflow on whose behalf the submitter is working. The caller supplies this label when it differs from the submitter. | `compiler-team / nightly-eval` |
| Topic | Short, reusable label for the work. | `compiler-replay` |
| Reason | One line explaining why this particular job is using the worker. | `Verify the close snapshot before publishing the comparison` |

Record these fields at submission and preserve them on the receipt across
disconnects, collection and cleanup. Require a topic and reason. Show
the attribution beside the short job ID, worker, state and age in the
ordinary active-job list. Two sessions sharing a credential can identify
their work with distinct requester labels. Keep the authenticated
submitter visible in both rows. Requester labels describe responsibility;
the worker's access policy governs who can act on a job.

Treat topic, reason and requester as display text for the authorized
audience of that job listing. Callers choose those values explicitly and
can use an opaque case label for blind work. Prompts, arguments, local
paths, conversation identifiers and job contents are private by default.

For acceptance, stage two jobs through the same service account on behalf
of different workflows. From the authorized operator view, identify who
requested each and why it is running using the listing alone. Reconnect
and collect one job, then verify its receipt retains the same attribution.

## Timing-sensitive runs on a shared worker

In v1, a submitter can mark a run `timing-sensitive`. Show that intent
in the job list. On the receipt, record time waiting to start separately
from execution time, the number of other tracked executions at start,
and whether another execution overlapped later. Mark unknown coverage
explicitly. A zero count covers the worker's own registry only.

The start count includes already executing peers. The later-overlap field
records whether another tracked execution started while the marked job
was active. Preserve these observations on the job receipt after cleanup.
Expose aggregate measurements and keep peer identifiers, owners and
topics private.

### Deferred quiet-start queue

Revisit a bounded wait for quiet if the receipts show that contention
regularly spoils measurements. For example, a benchmark could request up
to two minutes for other tracked executions to finish before it starts.

The worker should consider executing jobs when deciding to start.
Queued work, a retained directory and a completed job awaiting collection
consume no execution slot. Make the admission decision and mark the
selected job running together so two waiting benchmarks cannot both
claim the same empty slot. While waiting, show the reason and deadline.
When the wait expires, start under the ordinary scheduling policy and
record whether overlap was observed or the observation was unavailable.

If the queue is introduced, exercise three cases: a busy worker clears before the deadline, the
deadline expires under load, and another job starts mid-measurement.
Verify the recorded conditions in each case and include a retained,
completed job in the first case to catch false waits.

## Lessons to carry forward

### Execution isolation

Each execution host runs the controller under a dedicated, unprivileged
worker account. This limits the controller's access to the operator's
personal files and credentials even if it mishandles a job. An offload
credential grants access only to the worker entry point. The administrator
owns the launcher, credential broker configuration and limits on job
permissions. The worker account can read those limits but cannot change them.

Every submitted command and its descendants run
inside a worker-enforced boundary scoped to that job. The trusted worker
controller owns dispatch, receipts and cleanup outside that boundary.
The job gets its own writable workspace and scratch space, read access
to its approved toolchain, and the network or broker access declared by
its execution profile. The controller records the effective backend and
policy revision. If it cannot apply the requested profile, it reports
that condition before starting the workload.

Qualify native nono first on FGX using the existing macOS toolchain and
grants scoped to the current job. Revisit a fresh Linux VM per job when a
workload requires Linux or a required isolation check cannot be satisfied
by the native profile. A VM would add a guest kernel and disposable
workspace, with the image, host shares and broker connection forming part
of its boundary. Both approaches share the physical worker's resources.
[nono sandbox model](https://www.nono.sh/os-sandbox)
· [Apple Virtualization](https://developer.apple.com/documentation/virtualization/running-linux-in-a-virtual-machine)

Keep the qualification fixture reusable for a future backend. Run two synthetic
jobs at once. Each must complete a real build, use its own scratch files
and collect its own results. Verify that both the workload and a child
process are denied access to the sibling's test marker, a synthetic host
credential and the controller's records. After cleanup, check that the
other job continues and that the next job starts with a fresh workspace.
Measure startup, build and cleanup times separately. Qualify brokered
model access separately from the standard build profile.

### Execution modes

The submitter supplies a self-contained nono profile with every dispatch.
Both modes have submitter-side defaults.

| Mode | Default use |
| --- | --- |
| `standard` (default) | Builds and tests in the job workspace with network access blocked. |
| `llm` | Model-backed jobs using a named provider through the worker's credential broker. |

For a manual job, the submitter's `voff exec` resolves the selected
default, including any inherited settings, and sends the resulting
profile. An eval harness uses the same dispatch contract. The worker
never resolves a mode name or profile reference against local defaults.
Changing a default on the submitter applies to new dispatches without
reprovisioning workers.

The worker checks the complete request against its administrator's
permission limits and the authenticated submitter's grants before
launch. It runs the supplied profile if it can enforce it. Otherwise
it rejects the request with the specific unsupported or disallowed
setting. It must not silently substitute or relax a profile. The worker
still assigns the private job workspace, protects sibling jobs and
control files, and binds any approved broker route to worker-held
credentials. The submitter cannot override these protections.

Every authorized submitter has standard access. LLM access requires
an explicit grant for that submitter on that worker. The grant follows
the key binding and its expiry. Revocation clears the grant. An LLM
dispatch also requires a configured broker for its selected provider.

The immutable dispatch includes the mode, resolved profile contents and
provider when applicable. The worker computes the SHA-256 digest of the
supplied profile and records it in the accepted job receipt. A retry
with the same job ID and different profile contents is a conflict. The
submitter retains the dispatched contents for replay even if its defaults
later change.

The STANDARD default and the Claude LLM profile include nono's
`homebrew_macos` group. It grants read access to `/opt/homebrew`,
`/usr/local/Cellar` and `/usr/local/opt`. Workers can use newly installed
tools without a voff release. The administrator owns changes to the shared
installation. Check that jobs can read installed tools and that writes
to the Homebrew prefix are denied in both modes.

The STANDARD default also grants read access to the administrator-managed
OCaml 5.3.0 switch at `/opt/voff/toolchains/vog-ocaml-5.3.0/_opam` and
the Apple Command Line Tools command, library and SDK directories. Its
`PATH` puts the switch and direct Apple tools ahead of system shims, so a
native link can run without a shared xcrun cache. The profile sets
`OPAM_SWITCH_PREFIX` to the switch, `CAML_LD_LIBRARY_PATH` to its two stub
library directories, and `SDKROOT` to the Command Line Tools macOS SDK.
The worker checks these values and read paths against exact allowed entries.
The profile allows shell redirection through `/dev/null` and grants
read access to `/dev/random`, `/dev/urandom` and `/dev/zero` for runtimes.
The Claude, GLM and Codex LLM defaults and worker limits grant the same
exact switch, Command Line Tools command, library and SDK read paths for
model jobs that build Vog. Their broker launchers do not set build-tool
environment variables; the staged workload supplies those values.

**Implementation status (0.1.28).** For STANDARD and Claude jobs, the
submitter sends its resolved JSON profile and retains the bytes locally
for retries. The worker admits a closed set of settings, records the digest,
and launches with the admitted per-job file in its private control
directory. Nono reserves `PATH` in its profile environment, so the
profile sets `VOFF_JOB_PATH` and the STANDARD job shell exports that
value as `PATH` inside the sandbox. The CLI selects the bundled default.
Explicit experiment-specific overrides remain future work.

Claude admission checks the submitted profile against the worker's trusted
broker configuration. Filesystem reads may be narrowed. Credential
injection, the allowed upstream endpoint, protected paths and sandbox
controls must match the worker's rules. The private profile file contains
the credential reference. The worker supplies the credential at runtime.
Provisioning manages the broker launcher and the fixed lifecycle smoke
recipe, discovers the nono executable and accepts an explicit `--nono PATH`.

The first route adapts Surplex’s Claude subscription proxy. Each accepted
Claude job gets its own nono session and a substitute OAuth credential.
The supervisor injects the worker token only for the configured upstream
`POST /v1/messages` request. Provisioning and grant administration stay
on the worker. The provider selection belongs to the immutable dispatch
request and is recorded with the effective policy digest. A worker without
a configured credential broker rejects new LLM dispatches.

The GLM route adapts Surplex’s Pi launcher and Z.ai Coding Plan broker.
The submitted profile pins the upstream to `api.z.ai` and the sole
permitted request to `POST /api/coding/paas/v4/chat/completions`.
The job receives a substitute key and a loopback route for its own nono
session. A focused qualification checks the model response and denial of
access to the worker credential.

The Codex route adapts Surplex’s ChatGPT subscription supervisor.
The administrator authorizes a dedicated worker login by device code.
Before publishing a new bearer, the supervisor serializes refreshes and
checks the enrolled account. The last published bearer survives a failed
refresh. Jobs receive the per-session substitute credential for
`POST /backend-api/codex/responses` and keep their Codex state in the
job workspace.
The default Codex profile permits an exact read of the `/etc` entry so
the CLI can resolve it on macOS. It permits recursive reads under
`/private/etc/codex` for administrator-provided Codex configuration.

`voff worker provision --claude` enrolls the worker subscription at a
terminal. On first use the administrator signs in as the invoking user
and pastes the setup token into a hidden prompt. Voff chooses the storage
path and reuses the installed token on subsequent runs. A scripted
installation or rotation can supply a private file explicitly.

The credential route fixes its upstream to HTTPS on port 443. Network
filtering in nono 0.82.0 also admits the Anthropic hostname to its forward
proxy. Its policy inspector allows that host on port 8443, for example.
The endpoint check and the credential injection rule both restrict the
authorized model request to `POST /v1/messages`.

### Claude proof rooms

An experiment may require a prover to work with Lean while its own Claude
project store stays private. A proof-room dispatch selects a worker-owned
launcher. Claude receives the prompt and broker connection in a fresh
harness directory. Its entire tool inventory consists of four MCP tools
for reading, writing, editing and running shell commands. Those operations
execute in a separate offline nono process with a writable room and
read-only Lean runtime. Shell descendants inherit the tool sandbox.

The synthetic qualification pairs a successful room read and compilation
with permission denials from both the file reader and a shell descendant
against the same private marker. The supervisor checks the marker and
witnesses a native oversized tool result in the job's Claude project
store while Claude is running. The submitter checks the native tool calls,
results, compiler pin, and collected artifacts before requesting cleanup.

### Future experiment-specific controls

A later iteration can expose per-experiment overrides in the submitter
CLI. These use the same self-contained dispatch profile and worker
admission checks as the two defaults.

For a blind review, demonstrate that the configured model can answer an
ordinary prompt and the agent can inspect the supplied fixture. Pair this
with a denied read of a synthetic answer file and a denied request to a
controlled lookup endpoint. Account for provider-side search tools as
well as worker network access when claiming a lookup restriction. If the
route cannot enforce the requested control, report it before dispatch.

### Job lifecycle

The submitter owns execution deadlines. STANDARD and LLM jobs, including
proof rooms, default to unlimited runtime. A submitter may set a positive
duration in seconds at dispatch. This choice is immutable for the job ID.
The worker measures elapsed time from launch and enforces the requested
deadline through its cancellation mechanism. Receipts identify timeout as
the stop reason and preserve the observed native outcome. After a
verified runtime deadline stop, preserve declared files for individual
retrieval. The owner explicitly confirms loss of the uncollected
workspace with `voff discard JOB_ID --failed` once the execution lease
is idle. An earlier staged discard reservation does not authorize
deletion of a deadline-stopped job. Qualification drivers can choose a
finite duration for their own synthetic jobs.

Measured Claude proof rooms can instead bind a prover-time allowance to
dispatch. The worker arms this clock at prompt release after the Claude
process and proof-room tools are ready. The receipt distinguishes setup
from elapsed prover time. A verified prover cutoff preserves the native
outcome and attempts to seal the present declared outputs, with explicit
evidence for missing submissions. Unverified shutdown cannot establish
the set of files at cutoff. Preserve failed seal attempts. If collection
must seal from the retained workspace, record that recovery before
copying so it remains visible even when the receipt publication is
interrupted. Reuse any committed seal without opening the workspace.
The submitter collects the sealed manifest and uses its digest for cleanup.

On successful measured proof-room completion, the prover may submit a
proof, a counterexample report, or both. Seal the declared room files that
exist and authenticate missing room paths in the manifest's `absent` list.
A declared native trace is required evidence. Collection preserves the
observed terminal outcome so a report-only submission can be adjudicated
as a normal completion.

A submitter can retrieve one declared regular file for diagnosis after
a snapshot completes or is cancelled, even if another declared output
is missing. When a committed seal exists it supplies the file. Otherwise
the worker reads the retained workspace. The submitter verifies the
file's digest before publishing the local copy. Retrieval preserves the
job outcome and collection history.

For an uncertain snapshot whose controller lease was lost, its owner
may explicitly request a diagnostic copy of one declared regular file.
Read the identified workspace without repairing permissions. Verify the
copied bytes against the inspected file digest before publishing them.
The copy receipt identifies its provenance and preserves the unknown
outcome. A later writer may change the source. Diagnostic retrieval
grants no authority to clean or discard the workspace.

During handback and removal, the worker restores its reserved workspace
root to mode `0700` if the owner retains read, write and search permission
and the root grants only extra read or search permission. The worker verifies
the device, inode and owner on the opened directory before changing its mode.
This repair applies only to the snapshot workspace root after the job stops
or when discarding an unlaunched snapshot.

Stage data separately from dispatch. The caller records a job ID before
upload so a dropped reply can be reconciled with `voff status JOB_ID`.
Bind the staged job to the authenticated submitter, the snapshot digest
and its attribution. Publish a staged receipt only after the worker
has verified every file. Discarding a staged snapshot frees its space
and leaves a receipt for that ID. Staging alone grants no execution mode.

For the GROUND-5 adapter, use a new job ID for each turn. Its existing
stage builder already assembles the next input from a Git pack, a sealed
packet and, when needed, the lead's resume transcript. Carry forward
verified declared outputs from the preceding job and add the reader's
advice to the new snapshot. A transport retry within one turn reuses
that turn's ID. Rehearse checkpoint-to-continue recovery on synthetic
jobs before using this approach in a paid run.

- In v1, the authenticated submitter can explicitly cancel a job it
  submitted. A staged job terminates without dispatch. For a running job,
  the worker records `cancelling` before its controller stops the job.
  On macOS, the controller covers all process groups in the launch
  session. On Linux, it covers the launcher's process group.
  Status and cursor-based watch expose the resulting
  terminal state. A retry returns the recorded outcome. Cancellation
  preserves diagnostic evidence and the workspace until explicit cleanup.
- A worker that proves the workload never started publishes a terminal
  `not_started` outcome with a public reason and null exit and signal.
  Once launch may have begun, a lost controller leaves an uncertain
  outcome. Historical receipts retain their original meaning. Repeating
  the accepted dispatch returns the recorded outcome. To try again, the
  submitter stages a fresh job ID. The owner may discard a verified
  pre-launch failure with `voff discard JOB_ID --failed`.
- The owner can explicitly discard a completed, failed snapshot's
  uncollected workspace with `voff discard JOB_ID --failed`. This
  requires a known nonzero exit or signal. A sealed output set belongs
  to the collect-and-clean path, including when its receipt publication
  was interrupted. A discard of a failed job records its intent before
  removing files. Retrying that intent preserves the original outcome,
  receipt, logs and watch history.
- When a STANDARD command exits zero but omits a required output, the
  owner can retrieve individual files and explicitly abandon the
  unsealed workspace with `voff discard JOB_ID --incomplete`. The
  worker verifies the outcome and missing paths, records the disposition
  before deletion, and preserves the exit status and both path lists.
  A complete or sealed handback still requires verified collection.
- The owner can use the same explicit discard after a cancelled proof
  room's verified prover timeout if the cutoff output seal failed, no
  seal was committed and the execution lease is idle. The owner can
  retrieve individual declared files before choosing disposal.
- Give each request a durable identity before network transmission.
  Repeating a request after a lost reply must return the existing
  operation. Keep worker exit, transfer failure and unknown execution
  distinguishable.
- Keep ownership and isolation per job. Concurrent sessions should be able
  to use a large worker. A sibling's unreadable source and credentials
  must be demonstrated on the deployed worker before blind evals share it.
- Distinguish the last worker observation from actual task progress.
  Expose output growth when observable. A quiet stream is insufficient
  evidence for a stall; a heartbeat alone establishes liveness only.
- Collect explicitly selected regular files and verify content hashes
  before cleanup. An incidental symlink in scratch should have no bearing
  on an unrelated declared output. Preserve failed command evidence.
- Keep test/build and brokered model execution as distinct worker
  policies. Record actual versions and capabilities. A successful SSH
  handshake does not establish that a model credential or toolchain works.

## Monitoring, failures and completion

On the execution host, `sudo voff worker status` gives the administrator
a read-only view across submitters. Show which jobs hold a live execution
lease, which are inactive, and which have an uncertain outcome. Show
where the worker stores job workspaces and control records, including
logs, and how much disk space each consumes. Account for storage left
behind without a matching receipt. A newly provisioned worker with no
jobs should report an empty snapshot. Submitter-facing `voff status`
continues to use the authenticated submitter's view.

The submitter can read one job’s bounded stdout and stderr with
`voff logs JOB_ID` over its existing pairing. The worker checks job
ownership before opening either stream and resolves both names within
the job’s control directory. Show how much output each stream retained
and whether it came from the beginning or end when truncated.

When a smoke job fails, save its terminal status before requesting
stderr. Include the returned stderr in the local receipt and display it
with the outcome. If retrieval fails, report both the known job outcome
and the command to retry log retrieval for that job.

Keep three timestamps visible: the submitter's last contact with the
worker, the controller's last observation of the workload process, and
the last observed work activity with its source. Sources can include
stdout/stderr growth, a declared result file changing, or a structured
milestone such as a gate starting. Milestones are optional workload
reports. Activity is evidence of work, not a percentage-complete estimate.
Expose timestamps and counters without publishing private output.

The worker records job transitions durably, with ordered event IDs.
Each paired submitter has a stream on the selected worker. A page of
`voff watch` includes ordered event IDs that double as exclusive
resume cursors. The worker records a transition with the same durable
receipt update that records the job state. Cleanup retains that history.
Repeated reads can deliver an event again until the consumer checkpoints
its ID. The consumer records its pending notifications before advancing
its cursor. A client
that was asleep can recover exits and failures even if the whole run
occurred between polls. If contact is lost, show the last confirmed
state, its age and the observation gap. A quiet interval can trigger a
new check of process and activity signals. Report sustained silence as
attention-worthy according to the caller's threshold. Silence alone
never cancels or redispatches a command.

Record the attempt's terminal outcome, including exit code, signal or
enforced deadline when known. Preserve an unknown outcome when the
controller cannot establish it. Track collection, local digest
verification and remote cleanup separately so a collection failure after
a successful exit can be retried without executing the workload again.
Receipts for these operations identify the job and execution attempt.

The eval harness consumes these observations and decides which updates
to post. In its own delivery record it distinguishes an event observed,
a notification queued and a notification acknowledged. Retain pending
events across reconnect and deduplicate by event ID. V1 uses catch-up
on reconnect for an offline submitter. FGX continues the accepted job
and retains its events until the submitter can read them. Immediate
offline alerts and an always-on subscriber are deferred.

Include a selectable monitoring smoke. Use a quiet fixture that writes
its declared output, a silent fixture that exits nonzero, and a client
which disconnects before exit. With the submitter stopped, let each
fixture finish on the worker. Restart the submitter and verify activity
attribution, recovery of both outcomes from the saved cursor, and one
operator-visible notification per eligible event
when the harness exercises its delivery integration.

## Provisioning, pairing and authorization

Provision the dedicated `voffworker` account once per execution host. Submitter-only machines
need only the client. The provisioning preview identifies the account, its
permissions and any administrator action required. On rerun, verify the
existing account before using it. When the identity and containing paths
establish that voff manages a directory, include recoverable permission
drift in the provisioning plan. Show the observed and intended metadata,
recheck the reviewed directory when applying, and verify the result.
Repair the home, job state and enrollment directory entries individually.
Preserve the ownership and permissions of their contents.

When macOS has a local Remote Login
access group, show a missing service-account membership in the plan.
On confirmation, validate the restricted SSH endpoint and its authorization
files, add the service account to the existing group, and verify membership.
System-wide Remote Login remains a separate host administrator setting.

Worker uninstall retires the service account and its managed SSH access.
Show the job data at stake and offer archive, permanent deletion, or
cancellation. Default to a private archive in the invoking operator’s
`~/voff-archive`. Let the operator choose another folder. Archive job
records, workspace contents and the dedicated account's generated home
directories. Retire recognized macOS user services after confirmation
and a fresh check of the worker identity, leases and processes. Block on
active or uncertain jobs and unexpected processes. Remove the worker’s
installation and access configuration. Show the full destination before archiving
and require explicit confirmation for permanent deletion. An interrupted
retirement must retain the data needed to resume the confirmed operation.
Submitter data belongs to the submitting user even on a self-offload host.

The worker controller reads the synthetic credential before and after the
STANDARD isolation fixture. Verify separately at deployment that the
dedicated account cannot read a synthetic file private to the host owner.

A setup command starts with the role on the machine where the operator
runs it, then names the action and, where needed, its object. For example,
`voff submitter pair worker` records the worker connection on the submitter.
Provision each role once. Then perform these three steps for every
submitter–worker pair, including two roles on the same machine.

1. On the submitter, `voff submitter share-key --address HOST` sends its
   provisioned name and public key to the worker. Prompt for an omitted
   address. Report success after the worker records the pending request.
   Retrying the same request is safe.
2. On the worker, `sudo voff worker authorize submitter` lists pending
   requests by submitter name and key fingerprint. The operator selects
   the expected request, reviews the grant and confirms it. Only this
   decision grants job access. A submitter name in a request is self-reported.
3. On the submitter, `voff submitter pair worker --address HOST` verifies
   the worker host key and connects using the approved submitter identity.
   Save the pairing after the authenticated worker identifies itself.
   `voff status --host NAME` checks the resulting connection.

Use this sequence for loopback, local MagicDNS and remote addresses.
Pairing discovers the host key locally or through the identified tailnet
peer. Every address still
requires a pending request, explicit worker approval and authenticated
pairing. The submitter needs only voff and its own credentials. The
worker administrator can revoke a grant with
`sudo voff worker revoke submitter`.

A worker must be able to receive a request before the submitter has a
grant. Accept connections on loopback and the worker’s Tailscale interface,
subject to the tailnet access policy. Run intake as the unprivileged
worker service account. Validate the submitter name and Ed25519 public
key before recording a request. Bound the pending queue and keep it
separate from active grants.
Receiving a request gives no access to jobs, the grant ledger, other
requests or a shell. Bind approval to the selected key fingerprint so a
later request with the same name cannot change what the operator approves.

Apply the same design principles to command arguments as to the commands.
Give each setup action one spelling (VDP_PRI_OOW). Name its inputs so the
operator can predict the effect (VDP_PRI_XPL). For example, the worker
name identifies the pairing, the address locates its SSH endpoint, and
the host key identifies that endpoint. When required input is missing,
show the exact flag that supplies it (VDP_PRI_DX).

Each provisioning role accepts flags and interactive answers in the
same invocation. Use the supplied values and established defaults,
then ask only for required values still missing. With no interactive
input, report the missing flag. Show the resulting plan before asking
for consent to apply it. Preview ends after showing the plan.

The `--name` flag names the role being provisioned. Provisioning a
submitter creates one SSH key pair, reusable across workers. Its private
key stays on that machine. Both roles default to the local hostname on
first provisioning. Each role keeps its chosen name across provisioning
reruns and hostname changes. A worker can be provisioned before any
submitter exists.

Each worker administrator decides which submitter keys that worker
accepts. Authorizing a machine binds its public key and name at the
selected workers. Other submitters can be offline or unknown to it.
Workers use the authenticated identity for job receipts and ownership
checks. Run `voff submitter provision` and `voff worker provision` on the
machine taking each role. On the submitter, `voff submitter pair worker`
uses the address and verified SSH host key to query the authenticated
worker for its provisioned name. For self-offload, select the local SSH
server’s public key when all resolved addresses are local. For automatic
remote discovery, match the entered MagicDNS name or node IP to a unique
peer in the submitter’s Tailscale status. Query that peer over its tailnet
interface for the worker’s Ed25519 SSH host public key. Pin the key before
SSH authentication and contact the verified numeric address for discovery.
The worker can answer the public-key query without creating a pending
request or changing a grant. An explicitly supplied, independently verified
host key takes precedence. Keep the operator’s address and the verified
key in the saved connection. Show the worker name, address and fingerprint
before saving. If the selected pairing already has a different pinned
key, report the conflict and preserve the saved pairing. An explicit `--worker NAME` checks the name
returned by the authenticated worker.

Revocation removes one submitter’s ability to issue new worker requests
and preserves its job records. Previously accepted work can finish.
An authorization can also carry an expiry. Each worker enforces its
own grants. An offline worker retains its previous authorization until
its administrator applies the change or the grant expires.

Qualify two independent submitters against two workers. Exercise the
same request, approval and pairing sequence against localhost and a
remote worker. Verify pending requests cannot run jobs, each approved
submitter sees only its own jobs, and revoking one preserves the other's
access. Exercise expiry, repeated requests and repeated revocation.

Proposed operator workflow: preview the changes for a role, apply them,
then check readiness. Run the same workflow again after an interruption
or an upgrade. A second application on a configured worker should report
no changes. One entry point should identify which prerequisite needs an
administrator, which steps already passed, and how to resume. Keep
provider enrollment optional for a build-only worker. Test first install,
interruption and repeat application on a disposable worker.

## Full and selective smoke checks

Run the full suite with `voff smoke`. It uses the same worker selection
as `voff status`. With one pairing, use it automatically. With several,
select one with `--host NAME`. An external configuration can be supplied
with `--config FILE`.
A check name after `smoke` selects a focused run. Full and focused runs
use the same checks and pass criteria.

```sh
voff smoke
voff smoke --host FGX
voff smoke lifecycle --host FGX
voff smoke isolation --host FGX
voff smoke watch --host FGX
voff smoke cancel --host FGX
voff smoke cancel --provider claude --host FGX
voff smoke cancel --provider glm --host FGX
voff smoke cancel --provider codex --host FGX
voff smoke claude --host FGX
voff smoke glm --host FGX
voff smoke codex --host FGX
```

The current suite includes lifecycle, workspace isolation, watch catch-up, cancellation
and focused Claude, GLM and Codex checks for configured, granted callers.
Isolation checks a job’s own workspace and a known sibling input through
the deployed launcher. The watch check observes a quiet success and a job that emits output
and fails. It recovers both terminal events from a saved cursor and
verifies their identities on replay. The STANDARD isolation smoke also checks
that a child inherits the restrictions on sibling inputs, a synthetic host
credential, and a controller marker. Deployment checks also cover filesystem
permissions on a host owner’s private files. Provider group selection is planned.

Include checks for transport and worker identity, a small real build,
dispatch and reconnect with verified collection and cleanup, concurrent
job isolation, configured experiment controls, and each configured
provider route. Each check sends a small real request through the
broker. Claude and GLM record the model reported by their CLIs.
Codex records the requested catalog entry and verifies the completed
turn through its native CLI events. Selecting Fable exercises
that route and its prerequisites without spending a call on Codex or
GLM. Smoke jobs use synthetic inputs and clean up only their own jobs.

For the full suite, take the expected capabilities from the worker's deployment
configuration. An expected provider with a broken login fails its check;
a build-only worker lists providers as unconfigured. An explicit request
for an unconfigured route must report that the request could not run.
Run independent checks after a failure and identify checks blocked by a
failed prerequisite. Print a per-check result and save a dated receipt
with worker identity, selection, duration and diagnostic. Return success
only when every requested, applicable check passed.

For acceptance, make one provider unavailable in a fixture. The full
smoke must identify it while reporting the healthy routes. Restore that
provider and rerun just its named check. Verify that it passes with the
same assertion and that the other providers receive zero new requests.

## Deployment acceptance

### First lifecycle smoke

Use a small build fixture with known output bytes and a single declared
artifact. Have the fixture also append one entry per invocation to its
job-local log. Record the job and dispatch request IDs on the submitter
before sending the request.

1. Drop the dispatch reply after the worker accepts the request. From a
   fresh submitter process, repeat the identical request with the same ID.
   Verify the worker returns the original execution and the invocation
   log contains exactly one entry. Reusing the ID with different arguments
   must produce a conflict.
2. Interrupt collection before the submitter records verified output.
   Reconnect and collect again. Check the artifact against the fixture's
   independently known digest and verify the invocation count is still one.
3. Clean up the verified job and read its receipt from a fresh process.
   Check the recorded worker exit, submitter, topic and reason. Run a
   second synthetic job alongside the first and verify it can finish
   and collect its own artifact after the first job is cleaned.

If the worker cannot establish whether an accepted execution started,
expose that uncertainty and preserve its evidence. Automatic resubmission
in that state could duplicate side effects. The lost-reply smoke covers
submitter recovery while the worker retains its execution record.

### Qualifying the FGX deployment

Run the first lifecycle smoke from FGX with FGX selected as its worker.
Verify the worker identity and execution account, reconnect from a fresh
submitter process, and check that changes to the staged copy leave the
submitter's original fixture intact. Repeat from a separate submitter
against the same FGX worker.

Qualify a new route on FGX alongside the current service. Exercise a
standard job, interrupt and reconnect the client, collect and independently
verify its output, then clear only that job. Repeat with two concurrent
jobs, and demonstrate isolation of their inputs, outputs and control state.
Exercise each broker family with a small real request. Point a disposable
eval replay at the new service only after those checks pass. Keep historical
Surplex receipts associated with their original transport.

## Choosing an implementation

Start with the worker installation and upgrade story. Which runtimes
can we count on in a freshly provisioned worker account? What must
remain available when a submitter disconnects or either binary is
upgraded during a job? What can the operator use to inspect the last
receipt when the service itself is unavailable?

Start with Rust for the submitter and worker. The native runtime project
already builds with Cargo, so this path reuses a toolchain the workspace
maintains. Build on a development machine and exercise the compiled
binaries on FGX under the worker account. Record which tools each role
actually needs: stock SSH, the nono executable and workload toolchains
have distinct purposes. A worker running a prebuilt offload binary
should need Cargo only if its assigned workload itself requires Cargo.

Use the first lifecycle smoke to validate deployment, child-process and
output handling, recovery from disconnect, and receipt compatibility.
Revisit the language choice if that exercise exposes a concrete blocker.
The eval harness can invoke the client as a separate process.
