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
