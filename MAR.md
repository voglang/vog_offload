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

## Claude independent pass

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
Claude coverage remains outstanding. Resume with the same committed
code once the FGX worker can report its Claude CLI version promptly.

The 0.1.37 build passed the macOS suite (325 tests passed, four ignored),
formatting and Clippy. The release binary built. Live verification of
the repaired controller requires worker reprovisioning.
