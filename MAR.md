# Worker execution review

Baseline `f48541b` (0.1.36). This review covers the STANDARD and brokered
execution paths, submitter authority, job and credential isolation,
interrupted dispatch, cancellation, collection and operator diagnostics.
The review chain is cumulative. Each reviewer receives the committed
disposition of the preceding pass.

## Codex sanity pass

A managed Codex Astra reviewer used a detached scratch checkout at
`f48541b`. It had scratch-write permission by instruction. The tracked
postcheck found three test-only diffs, in `tests/lifecycle.rs`,
`src/worker/outputs.rs` and `src/client/provider_smoke.rs`. Synthetic
fixtures used a local launcher and sample CLI events.

1. A launcher could exit and close its pipes while a same-group child
   was still producing the declared result. The fixture observed
   completion and collected the early value before the child finished.
2. Dispatch and detached execution held the worker-wide registry lock
   during external broker preflight. Status, watch and cancellation on
   unrelated jobs took the same lock. Preflight had no time limit.
3. Following interruption of digest-authorized cleanup, discard could
   mark a job cleaned while its sealed output remained. A later clean
   then accepted the recorded terminal state.
4. The Codex smoke classified only stderr when the CLI failed. A
   structured quota error on stdout produced generic exit code 24.
5. A completed job missing a declared output can retain its workspace
   indefinitely. Collection fails, clean requires a verified digest,
   and discard accepts only staged or cancelled jobs. Accepted and
   deferred to a separately designed explicit discard of unsuccessful
   jobs. It must preserve receipt and logs, handle partial outputs and
   clearly disclose data loss. The existing discard command also serves
   as a retry after uncertain dispatch, so broadening it silently would
   make a previously harmless retry destructive.

Findings 1 through 4 are accepted and fixed in this disposition.

- Normal completion waits for the launcher, log drainage and quiescence
  of its process group. The launcher PID remains reserved until the last
  possible cancellation signal. A gated child regression collects the
  final bytes after the child exits.
- Both broker checks run outside the global lock and revalidate state
  before publication or claim. Preflight has a ten-second deadline.
  Tests cover unrelated cancellation, cancellation before claim and
  stalled checks.
- Discard distinguishes the prior operation using the reservation and
  manifest. Retrying digest-authorized clean also removes seals left by
  the older implementation. Both interruption cases have regressions.
- The Codex smoke classifies structured failure events and stderr using
  sanitized reason codes. Its terminal failure includes a route-aware
  logs command for launcher diagnostics. Synthetic cases include quota
  and authorization errors and verify that raw values stay private.

The pass used synthetic workers. A live qualification of the changed
controller requires installing the reviewed build on a worker.

## GLM independent pass

GLM 5.4 at high reasoning reviewed `facc912` through Pi on FGX from a
committed source snapshot, with read/search tools and no shell. Its
report was collected, digest-verified and the review job cleaned.
An earlier orchestration attempt failed parsing the catalog selector
before calling Pi. Its failed snapshot has no complete output set,
an operational example of Codex finding 5.

GLM confirmed the four earlier corrections by inspection. It also
confirmed that uncertain jobs require special care before disposal
because execution may still be active. Cancelled jobs keep logs until
diagnosis and can already be discarded.

- F2, accepted-deferred. Listing and watch enumerate control receipts
  across submitters. A malformed entry can deny service to healthy
  scopes. Skipping an unreadable entry and returning a later cursor
  could permanently lose an event. A follow-up on watch recovery should
  index ownership independently of the receipt, isolate damaged scopes,
  and report an explicit recovery gap to the affected owner. Until
  then, retain the last good cursor and use local worker status to
  identify the unverified entry. No corrupt-file repair was attempted.
- F5, rejected as a retry bug. Before the first transport call the
  submitter durably pins the profile bytes. A missing acknowledgment
  cannot prove rejection. Replacing the profile on retry would violate
  the immutable dispatch contract. To change the profile, stage a fresh
  ID. Local retention is real and remains a separate, deferred storage
  policy decision alongside terminal evidence retention.
- Additional residual risks observed by GLM include a missing scoped
  event stream preventing publication, watch cost growing with total
  receipt count, and transport stalls outside broker preflight. The
  platform trust assumptions include nono enforcement on a shared worker
  UID and the documented read-only Homebrew group.
- F4, accepted-deferred for observability. The processes that can still
  produce a result must keep the job running and cancellable. A fixed
  post-launcher deadline would terminate legitimate background work.
  Follow up in worker activity and client status with an optional
  launcher-exit observation, independent of whether a group member is
  still writing. Failure to publish that observation must never abandon
  supervision. A zero native launcher exit alongside a cancelled state
  does not make cancellation a successful job result.
- F6, accepted-fixed for operations that read a missing job control
  directory. They now return the same stable unavailable response as
  an inaccessible job. Status and discard already handled an absent
  job. Regression cases keep corrupt receipts and unsafe control paths
  distinguishable from missing jobs.
- Integration. The worker provisioner retained an installed controller
  if its known feature checks succeeded. Version 0.1.37 adds a lifecycle
  capability check so provisioning can replace a 0.1.36 controller and
  reuse the configured provider enrollments. A synthetic upgrade test
  covers preview, candidate validation, replacement and idempotence.
- F3, accepted-fixed. Claude and Pi/GLM smoke fixtures classify known
  native authentication, quota, rate-limit, overload and timeout
  failures into fixed codes. Synthetic fixtures include the Claude
  reset message on successful and unsuccessful CLI exits, structured
  error envelopes and distinct GLM causes with the same HTTP status.
  Raw diagnostics are excluded from logs and receipts.
- F1 and F7, accepted-fixed. New uncertain receipts carry an allowlisted
  reason. Status, list, watch and local worker inspection show a fixed
  description without passing raw diagnostics through. New and historical
  uncertain outcomes expose null exit code and signal. When the launcher
  exited before fixture verification failed, the worker retains the
  observed native result as private evidence. Tests cover retained watch
  history, client views and the isolation fixture failure path.

## Claude startup failure

Result: `route-failed` at `c87f676`. The FGX Fable-high review produced
no report. With the review still running, a separate worker probe and a
submitter-shell probe both timed out running `claude --version` after
12 seconds. A local retry timed out after 60 seconds. The review job
was cancelled and its scratch workspace discarded. A fresh FGX review
attempt used a ten-second CLI startup check. It exited at that check
before invoking the model. Its empty outputs were collected and cleaned.

The installed Homebrew path referenced 2.1.334. The executable never
reported a version during these checks. The service status page reported
delays applying purchased credits. There is no evidence tying that
incident to the CLI startup timeouts.

Codex provided a same-family sanity pass and GLM an independent pass.
Claude coverage was outstanding at this point.

The 0.1.37 build passed the macOS suite (325 tests passed, four ignored),
formatting and Clippy. The release binary built. Live verification of
the repaired controller requires worker reprovisioning.

## Closing Claude independent pass

Claude Code 2.1.334 recovered on FGX. Fable 5.2 at high effort reviewed
`269f90f` through the voff Claude broker, using read-only tools on the
committed snapshot. Job `a19dfec349524e8e8210c2bcbaf67b58` completed.
The submitter verified the report and cleaned the worker workspace.
The later Tailscale client diagnostic was outside that snapshot.

1. **Controller qualification.** Capability-based provisioning retains
   a compatible controller even when its bytes differ. Verified on FGX
   that the installed controller reports 0.1.36 and rejects the new
   lifecycle capability check. The reviewed provisioner will therefore
   select replacement. No worker upgrade was applied during this review.
   Rejected as a blocker for this FGX upgrade. Accepted-deferred for
   future provisioner work: specify exact-build selection where required
   and add reviewed migration paths when the GLM or Codex launcher
   changes. Current provisioning refuses an unrecognized launcher.
2. **Known pre-launch failure.** Accepted-deferred to the job recovery
   contract. The detached controller can fail preparation before the
   durable claim and spawn, yet the receipt records uncertainty. Split
   an explicitly verified pre-launch rejection from the genuinely
   unknown outcome in the protocol, then allow owner-directed disposal
   for the former. Preserve the immutable dispatch and historical
   receipt semantics. A missing field alone must not authorize a second
   invocation on historical jobs.
3. **Cancellation scope.** Accepted. README now states that ordinary
   child process groups as well as daemons may survive cancellation.
   Deferred broader supervision and a broker-mode cancellation smoke
   to the cancellation work. PID alone is subject to reuse. A design
   for post-crash diagnosis must bind the process identity to the host
   boot, start time and controller evidence before acting on it. The
   STANDARD smoke does not establish broker descendant placement.

4. **Historical watch data.** Accepted-fixed. A literal stream, receipt
   and cursors captured from the 0.1.36 writer now exercise a numeric
   exit on an uncertain event. The current worker replays the same
   ID with a null exit and signal, preserves the stored receipt, and
   resumes from the old cursor after a new job publishes an event.

Fable found no demonstrated authorization, profile-binding or credential
defect within its inspection. Outstanding qualification includes broker
process isolation, the shared worker UID, uncertainty recovery and live
verification after provisioning. Other residual observations include
the shared conflict code and absence of a nono binary digest in job
receipts. These are limits on the assurances the review provides.

## Follow-up on failed jobs with missing outputs

0.1.38 addresses Codex finding 5 for completed snapshots with a known
nonzero exit or signal. The owner can use `voff discard JOB_ID --failed`
to retire the workspace and forgo uncollected outputs. This records the
disposition and retains execution and diagnostic evidence. A completed
seal still requires collection and digest-authorized cleanup. Pre-launch
rejection and uncertain execution remain separate recovery decisions.

## Follow-up on pre-launch recovery

0.2.1 addresses the closing Claude pass’s second finding. A new
controller records when execution is still before the launch claim.
It can publish `not_started` after a verified failure there or after
the OS reports that spawning the launcher failed. Losing the controller
around spawn leaves the outcome uncertain. A historical receipt with
no launch marker retains its original recovery semantics.

The owner can discard a verified `not_started` snapshot with
`voff discard JOB_ID --failed` and use a fresh job ID for a new attempt.
The original job ID remains bound to the first dispatch.

## 0.2.1 review brief

Start from `ef5e1e9`. Assume one operator owns the submitter and worker.
On a single machine the operator offloads to isolate a job from their
login session and other jobs. On roughly two to four machines they also
offload to use spare capacity, usually across a LAN or tailnet. Jobs
can run model-invoked tools. The operator can trust both machines and
still need the worker to protect credentials, sibling workspaces and
private proof transcripts.

Follow one job from dispatch through collection and cleanup. Consider
an ordinary interruption at each operator decision. A laptop sleeps
after dispatch but before the reply. A prover hits its deadline after
writing a report. A tool child is still writing when cancellation is
requested. Two jobs overlap, or the operator reconnects and repeats a
command. For each case, ask what the operator sees, whether it is safe
to retry, which bytes can be collected and what can safely be deleted.
A credible answer of “outcome unknown” is useful when it prevents a
duplicate run or preserves the only copy of a result.

Prioritize findings by the trigger a real operator could encounter,
the consequence and the available recovery. Record the receipt or
source path that supports the claim and a small way to verify it.
Even an uncommon event deserves attention if one plausible laptop
failure can expose private data or destroy irreplaceable work.
Keep a reference backlog for findings that depend on public ingress,
mutually distrustful machine owners, fleet-scale scheduling, or unusual
combinations of failures. For each, name the assumption that would
bring it into scope. Escalate any such finding that also has an
ordinary self-offload or small-network failure path.

### Codex sanity pass on 0.2.1

A managed Astra reviewer at high effort inspected `ec103b5` (worker
code `ef5e1e9`) in a detached checkout with scratch writing allowed.
Its synthetic Mac worker reproduced the first two findings. The
checkout had no tracked changes afterward. The lead confirmed all
three findings and committed the fixes in `5762498`.

1. **Early completion and stale collection — accepted-fixed.** A
   helper closed its logs and moved to another process group in the
   same job session. The worker reported completion and sealed the
   early file. The helper later finished the file, but collect still
   returned the early bytes. Normal macOS completion and its deadline
   recheck now wait for the session. The regression requires the final
   bytes on natural exit and verifies cancellation on timeout.
2. **Lost collect reply and premature cleanup — accepted-fixed.**
   The worker accepted clean with the digest from status after sealing
   an output with zero bytes downloaded. It removed the only copy.
   The new worker records sealing separately and requires confirmation
   from the submitter before starting cleanup. The updated submitter
   confirms after publishing or re-verifying the local destination.
   Tests exercise a lost confirmation reply and retry at the same path.
   Historical events retain their original meaning. Older workers still
   require operators to use the digest from a successful local collect.
3. **Stranded cutoff handback — accepted-fixed.** A declared proof
   file that was a directory prevented sealing. The owner could
   retrieve usable files but had no supported way to retire the
   workspace. Explicit failed discard now checks owner, verified
   stop, recorded seal failure, absence of a seal, and an idle lease.
   An eventual successful seal retains the earlier failure and its
   later confirmation time.

The reviewer audited the fixes. The first two were resolved. For the
third, it traced a controller loss between recording shutdown and
attempting the first seal. Commit `647de16` records recovery before
copying fresh workspace bytes, records a failed recovery that can be
explicitly discarded, and replays an existing seal with its provenance.
The reviewer confirmed the remaining case resolved. The local macOS
suite at the first fix passed 430 tests with four ignored. All 32 worker
output tests and the client provenance regression passed on the
follow-up. A shell-transport lost-reply test ran here; the private
Unix socket test took its environment skip.

### GLM independent pass

GLM 5.4 at high effort inspected committed snapshot `b8e6b2e` through
the read-only Pi tools on FGX, job `1bfbd3cb99694aa9b48113a428aceb8b`.
The submitter collected the report and cleaned the job. The reviewer
confirmed the three Codex dispositions and the pre-launch claim guard.

1. **Exit zero with an incomplete handback — accepted-deferred.**
   A typo in a required output can leave a completed STANDARD workspace
   that cannot be collected or retired. The owner can retrieve valid
   declared files first. The failed-discard eligibility test explicitly
   protects successful exits. A future owner-directed abandonment operation
   should make loss of uncollected successful work explicit and preserve
   its receipt. This is a practical backlog item for a single laptop.
2. **Uncertain job recovery — accepted-deferred.** The current CLI
   preserves the workspace; the admin can locate it through worker
   status. The controller-death fixture demonstrates that a workload
   can have run even when the lease is gone. Using the idle lease alone
   to authorize deletion is rejected. The practical backlog is diagnostic
   copying with explicit provenance and an administrator recovery decision
   backed by evidence that the writer has stopped.
3. **Blocking exec wording — accepted-fixed.** The guide now distinguishes
   the dispatch reply from the eventual worker outcome.
4. **Modified collect destination — accepted with documented recovery.**
   Exact-directory verification deliberately refuses extra entries.
   Collect into a fresh destination when Finder or another program has
   modified the original. Existing files remain intact. The cleanup error
   now leads with recollection; a version upgrade is conditional.

Reference backlog: a half-open SSH upload holding a stage lock across an
address change warrants a sleep/wake rehearsal if observed; consider transfer
cost if repeated restaging of large inputs becomes common. Deadline accounting
across worker sleep needs a specific clock requirement before changing it.
A deliberately detached new session falls outside the current macOS session
guarantee; revisit containment if a real tool needs that behavior.

### Closing Claude independent pass

Claude Fable 5.2 at high effort reviewed `3a8d6cf` through read-only
tools on FGX, job `e5510cebfb464e50a960ab4f892e8140`. It verified the
earlier fixes by inspection and found three practical issues. All three
are accepted-fixed in `5a6f841`.

1. **A stale plain discard could delete a timed-out report.** A
   submitter could retry disposal intended for an unlaunched job after
   the worker had run it and reached its runtime deadline. The synthetic
   fixture reproduced the deletion. Plain discard now refuses the
   worker-stopped job before recording disposal intent. Retrieve any
   declared partial outputs, then use explicit failed discard. Existing
   confirmed cleanup remains replayable.
2. **A build could strand an inactive workspace by changing its root
   mode.** A synthetic fixture reproduced the refusal after a change
   to 0755. For an owned, identity-matched directory, the worker can
   now restore private mode on the opened root when the only additional
   bits are read/search permissions. Shared-write permissions and
   replacement roots still require inspection. The fixture exercises
   the worker behavior; no deployed model was asked to change permissions.
3. **A relay refused a valid timing-sensitive dispatch.** The relay now
   accepts the same boolean as the worker for STANDARD and LLM exec;
   unrelated operations and malformed values remain rejected.

Fable inspected the fixes in a separate disposition audit at `5a6f841`,
job `596c887cb2ba4a82a86261cd9e3808a9`. It marked all three resolved,
retaining the shared-write directory limit and pointing out missing
direct discard coverage. Both Fable reports were collected and the
review jobs cleaned. The lead pinned each source archive to its commit;
the reviewer received a source tree without Git metadata.

Two additional tests now exercise discard directly on a manually cancelled
job with a 0755 workspace and a failed job with a 0750 workspace.
Both passed. The full macOS Rust suite passed 443 tests with four
ignored before these test-only additions. The library and lifecycle
suites passed again afterward. The sandbox skipped private Unix socket
binding. The worker on FGX still runs the original 0.2.1 build.

### Remaining priorities

The 0.2.3 follow-up adds owner-directed discard for an exit-zero STANDARD
job with missing outputs. The 0.2.4 follow-up adds read-only diagnostic
copying after controller loss. Retirement of an uncertain job remains
open when its writer may still be alive. Local recovery from
a malformed stored receipt that blocks a watch page or listing also
remains open from the prior review.

Reference backlog from the closing pass: a large interrupted download
restarts at the beginning; abrupt submitter termination can leave private
partial files; a slow large upload may exceed the relay time allowance.
Simultaneous collection can require retry on a job lock. A future
worker boot identity could aid investigation after reboot. These did
not block the small-deployment review.
