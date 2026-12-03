# What the eval harness needs from voff

- Written: 2026-11-29T17:37Z by the `vog_eval_iter` session (Claude Opus 5.5)
- Status: proposed requirements from the eval harness team

The maintainer wants more GROUND-5 runs, routed through voff instead of
Surplex. This note lists what `vog_eval_iter` needs before a paid run can
use voff, tied to what went wrong in GROUND-5 ITER_501. Most items are
already intended by [DESIGN.md](DESIGN.md); the section named after each
item is where. The command shape is voff's choice. The harness adapts to
whatever interface voff exposes.

Evidence: `worktrees/vog_trials/runs/ground5-iter501/operator/`
(`RESULT.md`, `stage-events/`, `timing-evidence.json`). The harness's
current Surplex adapter is `vog_eval_iter/evalh/backend.py`, and the
stage driver is `evalh/cadence_job.py`.

## Ownership

voff runs the job, moves bytes, reports what the worker observed, and
verifies collection. The harness decides stage order, prompts and
grading, and which observations to post to the operator. Notification
delivery stays in the harness. It will supervise from a Claude Code
session that is woken by background tasks.

## Needs, in the order a GROUND-5 stage uses them

1. **Submit a general workload.** Stage a snapshot (about 80–165 MB per
   GROUND-5 stage), run a named command in it, and collect the declared
   outputs. Model jobs need the brokered model policy for Claude, Codex
   and GLM (the Pi route). Build and test jobs need the toolchain policy.
   *(Execution modes; Job lifecycle.)*

2. **Several turns in one job.** A GROUND-5 implementation runs a
   checkpoint turn and then a continue turn in the same workspace. Between
   the two, the harness adds a small file (the reader's advice) to the
   snapshot. Surplex did this as "update the snapshot in place" followed
   by a second `exec`. Either support this, or say that each turn is a new
   job that carries the workspace forward. The harness can do either, but
   it needs to know which.

3. **Collect only the declared regular files, and let collection be
   retried.** In ITER_501, three handbacks failed to collect after the
   provider had finished: `symlink in artifacts:
   work/build/default/corpus`, `work/base-*/vog_specs`, and a `_build`
   manifest mismatch. B's first handback lost 3h 25m. Incidental symlinks
   and `_build` output outside the declared outputs must not block
   collection. A failed collection must be retryable without running the
   workload again. Keep the raw worker exit and the failed command's
   evidence. *(Job lifecycle; Monitoring: "collection, local digest
   verification and remote cleanup separately".)*

4. **Machine-readable status with a reliable terminal outcome.** For each
   execution attempt: state, exit code or signal or enforced deadline,
   and whether the outcome is unknown. Also whether the job was
   collected and whether it was cleaned. It must distinguish a worker
   exit, a transfer failure and an unknown execution. The harness
   refuses to grade a stage without a reliable exit, so "unknown" must
   never be reported as a number. JSON on stdout, with errors on stderr
   and stable exit codes.

5. **A resumable event watch.** Ordered event IDs with a cursor, so a
   supervisor that slept or lost contact can catch up without missing or
   repeating an event. *(Monitoring: "a resumable watch with a cursor".)*
   The harness turns these into one operator notification per event, and
   it dedupes by event ID.

6. **Activity evidence instead of a fixed stall alarm.** All five
   "no output for 300 seconds" alerts in ITER_501 fired on jobs that
   finished normally. The harness needs the three timestamps (last
   contact, last process observation, last activity and its source) and
   will apply its own threshold. A provider log growing, or a declared
   milestone such as "gate started" or "gate ended", should count as
   activity. Don't print a fixed-interval stall warning that the harness
   would have to scrape from stderr. *(Monitoring: the three timestamps;
   "the caller's threshold".)*

7. **Concurrent jobs on one worker, with sibling isolation demonstrated.**
   Three times in ITER_501 the harness itself refused to start because
   FGX had another job (`_check_before_upload` in `cadence_job.py`). It
   did that to protect blindness. That cost about 63 minutes, until the
   maintainer allowed sharing. The coexistence record also found sibling
   job directories readable. Once voff shows on FGX that a job cannot
   read a sibling's source or credentials, the harness can drop its
   exclusivity check. Record contention on the receipt for timing.
   *(Job lifecycle: "must be demonstrated on the deployed worker before
   blind evals share it"; Timing-sensitive runs.)*

8. **A smoke check per provider.** A Fable quota failure cost a retry,
   with 675 worker seconds lost and a 32-minute gap. After a quota reset,
   the harness wants to run one named provider check (Claude, Codex or
   GLM) before a paid retry, and to know that the other providers got no
   requests. *(Full and selective smoke checks.)*

9. **Cancel a submitted job.** This is needed for a stage the operator
   abandons. *(Job lifecycle: planned for v1.)*

## How the harness will qualify voff

The harness is building a full GROUND-5 rehearsal now, using stand-in
providers and a fake backend. It covers every stage from the reader to
the final lead, and it injects the ITER_501 failures: an incidental
symlink, `_build` output, a malformed `ATTACHMENTS.json`, a busy worker,
a quota failure, a silent but active gate, a launcher that dies, and a
supervisor that disconnects and reconnects.

Once voff can run general jobs, the same rehearsal runs on synthetic
FGX jobs through a voff backend, and that is the gate before a paid
GROUND-5 run. It would help to know when items 1–5 are usable, even
before 6–9 are.

## Adapter integration

The first part of item 1 is snapshot transfer. Persist a 32-character
lowercase hexadecimal job ID in the local stage receipt before issuing
`voff stage DIRECTORY --id JOB_ID --topic TEXT --reason TEXT --requested-by NAME`.
Select the worker with `--host NAME`. On success, parse the JSON object
on stdout and record the manifest SHA-256 with the job ID. After a lost
reply, query `voff status JOB_ID --host NAME`; retry the same upload if
needed. Use `voff discard JOB_ID --host NAME` to retire staged data.
For a standard job, dispatch with
`voff exec JOB_ID --output PATH -- PROGRAM ARG...`. Supply each output path
at dispatch. Once status reports `completed`, run `voff collect JOB_ID --dest DIRECTORY`. Collection can
be retried independently of execution. Use the verified output manifest
digest for `voff clean JOB_ID --digest SHA256`. The worker automatically
admits standard jobs from authorized submitters. Model stages require
an explicit LLM grant and a configured route. Claude stages select
`--mode llm --provider claude`; qualify the deployed route with
`voff smoke claude --host NAME`. On the paired Mac2 submitter, run
`scripts/smoke-claude-resume` to qualify native Claude resume across
two FGX jobs. The first job receives a random value and exports its
Claude transcript. The second restores that transcript under its own
project directory and must recall the value with the same session ID
and resolved model. This uses two live model turns. For Pi/GLM, select
`--mode llm --provider glm` and qualify the deployed route with
`voff smoke glm --host NAME` before moving an eval stage onto it.
Codex stages can select `--mode llm --provider codex` once
`voff smoke codex --host NAME` qualifies the worker subscription route.
A single-turn smoke qualifies dispatch and inference. Native Codex
transcript export and resume across jobs require a separate rehearsal.

On 2026-11-29 the operator ran the two-turn probe on `FGXV7L97N5-kai`.
Seed job `980d0399555948ae8d13f3c10d92ac68` and resume job
`523684cf4d894476bc97268952745d1c` passed. In the fresh job,
`claude-fable-5-2` recovered the exact value from the seed turn.
The submitter receipt is
`~/.local/state/voff/FGXV7L97N5-kai/claude-resume/run-dq4qh6ft/run.json`.

For an agent supervised inside nono, use the
[direct submitter profile](README.md#submit-from-a-nono-session) for FGX.
The remaining live check is to run `voff status` and the same two-job
probe from a session with the FGX pairing grants.
On 2026-11-29 the 0.1.17 submitter received FGX's SSH banner through
the active nono proxy. A separate `voff status` check with a synthetic
pairing and an intentionally unrelated host key reached FGX and stopped
at OpenSSH's host-key check, before submitter authentication.

For item 2, allocate a fresh job ID per turn and carry forward the
verified Git pack, packet and resume transcript required by that turn.
This matches the current cadence stage builder. The rehearsal must
exercise the checkpoint-to-continue handoff before a paid replay.

## Supervisor catch-up

For item 5, use `voff watch --host NAME [--after CURSOR]`. Each call
returns one page. Save `next_cursor` with the worker and submitter
identity after durably recording the returned events. Follow
`has_more` to drain the backlog. Deduplicate notifications by
`event_id`. Keep the cursor unchanged on a failed call. A `completed`
event carries the exit code or signal. With 0.2.1, a `not_started` event
means the worker verified that the workload never started. Record
`not_started_reason` with the stage evidence. A retry after fixing the
cause gets a fresh job ID. An `uncertain` event means the workload may
have run. Each pre-upgrade job contributes a
`baseline` with its observed state. The harness owns operator notification
and acknowledgment.
