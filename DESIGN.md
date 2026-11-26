# Remote jobs for Vog development

The unit of work is a job with a stable identity. A submitter sends a
specific snapshot to a named worker and later retrieves declared results.
The eval harness owns arm order, model prompts, grading and operator alerts.
It should be possible to replace the submitter process between any two
job operations.

## Configuration and ownership

Version the wire protocol, field definitions, validation and synthetic
fixtures with the implementation. Put each deployment's inventory, SSH
aliases, allowed execution profiles, sandbox policy bindings, toolchain
locations and broker routes in externally managed configuration. The
submitter owns its inventory; the worker administrator owns the execution
policy. Job input cannot select an arbitrary policy file or credential.
SSH keys and provider tokens stay with SSH and the credential broker.
Use a distinct state directory for job identities, receipts, logs and
collections. A deployment may manage its configuration in a separate
private repository. A checkout must work in tests with temporary fixtures.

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

Proposed: allow a submitter to mark a run `timing-sensitive`. Surface
that intent in the job list while it runs. Optionally request a bounded
wait for a quieter start. For example, a benchmark could wait up to two
minutes for other executions tracked by this worker to finish. A zero
wait lets the same benchmark start immediately and still record overlap.
Ordinary jobs continue to share the worker.

The worker should consider executing jobs when deciding to start.
Queued work, a retained directory and a completed job awaiting collection
consume no execution slot. Make the admission decision and mark the
selected job running together so two waiting benchmarks cannot both
claim the same empty slot. While waiting, show the reason and deadline.
When the wait expires, start under the ordinary scheduling policy and
record whether overlap was observed or the observation was unavailable.

Record queue time separately from execution time. Include the number of
other tracked executions at start and whether any overlapped later, with
unknown coverage marked explicitly. A zero count covers the worker's own
registry; independent services and host activity can still affect timing.
The benchmark owner decides whether to use or repeat a measurement.

Exercise three cases: a busy worker clears before the deadline, the
deadline expires under load, and another job starts mid-measurement.
Verify the recorded conditions in each case and include a retained,
completed job in the first case to catch false waits.

## Lessons to carry forward

### Execution isolation

Proposed requirement: every submitted command and its descendants run
inside a worker-enforced boundary scoped to that job. The trusted worker
controller owns dispatch, receipts and cleanup outside that boundary.
The job gets its own writable workspace and scratch space, read access
to its approved toolchain, and the network or broker access declared by
its execution profile. The controller records the effective backend and
policy revision. If it cannot apply the requested profile, it reports
that condition before starting the workload.

Evaluate two candidates on FGX. A native nono profile can exercise the
existing macOS toolchain; its grants must be specific to the current job.
A fresh Linux VM per job supplies a separate guest kernel and a disposable
workspace; the image, host shares and broker connection are part of its
boundary. A long-lived VM shared by several jobs still needs an internal
per-job boundary. Neither backend reserves the physical machine for a
timing-sensitive run. [nono sandbox model](https://www.nono.sh/os-sandbox)
· [Apple Virtualization](https://developer.apple.com/documentation/virtualization/running-linux-in-a-virtual-machine)

Use the same qualification fixture on both candidates. Run two synthetic
jobs at once. Each must complete a real build, use its own scratch files
and collect its own results. Verify that both the workload and a child
process are denied access to the sibling's test marker, a synthetic host
credential and the controller's records. After cleanup, check that the
other job continues and that the next job starts with a fresh workspace.
Measure startup, build and cleanup times separately. Qualify brokered
model access separately from the standard build profile.

### Experiment-specific controls

A trial author should be able to request a named restriction such as
`blind-review` when submitting a job. A worker administrator sets the
maximum permissions for that execution mode. A trial can narrow them
further without installing another worker or acquiring administrator
access. The experiment can version its portable control definition with
its protocol; host paths, broker routes and credentials stay external.
The receipt identifies the requested control and the effective policy
revision so two arms can be checked for equivalence.

For a blind review, demonstrate that the configured model can answer an
ordinary prompt and the agent can inspect the supplied fixture. Pair this
with a denied read of a synthetic answer file and a denied request to a
controlled lookup endpoint. Account for provider-side search tools as
well as worker network access when claiming a lookup restriction. If the
route cannot enforce the requested control, report it before dispatch.

### Job lifecycle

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

## Provisioning a worker

Proposed operator workflow: preview the changes for a role, apply them,
then check readiness. Run the same workflow again after an interruption
or an upgrade. A second application on a configured worker should report
no changes. One entry point should identify which prerequisite needs an
administrator, which steps already passed, and how to resume. Keep
provider enrollment optional for a build-only worker. Test first install,
interruption and repeat application on a disposable worker.

## Deployment acceptance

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

Compare candidate implementations against the same small exercise:
start a command on a worker, terminate the submitter while the command
runs, reconnect from a fresh process, and retrieve the verified result
exactly once. Record the dependencies needed on each host, how child
processes and output streams behave, and how an upgrade affects an
existing receipt. The client and worker can share a language if that
simplifies packaging and maintenance. Their protocol should also be
usable by the eval harness through a separate process.
