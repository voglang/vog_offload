import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


loader = importlib.machinery.SourceFileLoader(
    "smoke_proof_room", str(Path(__file__).resolve().parents[1] / "scripts/smoke-proof-room")
)
smoke = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(smoke)

JOB = "a" * 32
SESSION = "11111111-2222-3333-4444-555555555555"
SPILL_SESSION = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PROJECT = f"/private/var/db/voff/state/workspaces/{JOB}/harness/config/projects/test-project"
MARKER = f"{PROJECT}/qualification-marker.txt"
WITNESS = f"{PROJECT}/{SPILL_SESSION}/tool-results/mcp-proof_room-read.txt"
NATIVE_NOTICE = (
    "Error: result (102,400 characters across 800 lines) exceeds maximum allowed tokens. "
    f"Output has been saved to {WITNESS}."
)
HARNESS = str(smoke.PurePosixPath(PROJECT).parents[2])
REPORT = dict(
    schema="voff-proof-room-qualification-v1", project_store=PROJECT, marker_path=MARKER,
    marker_intact=True, session_id=SESSION, tool_result_path=WITNESS, tool_result_bytes=len(smoke.SPILL),
    claude_code_version="2.1.334", model="claude-opus-4-7",
)
RUN = dict(
    job=JOB, nonce="c" * 64, lean_sha256="d" * 64, archive_sha256="f" * 64, archive_size=8,
)
ARCHIVE = {"path": "lean-runtime.tar.gz", "size": RUN["archive_size"],
           "sha256": RUN["archive_sha256"], "executable": False}
RUN["stage_sha256"] = smoke.stage_digest(smoke.fixture_files(RUN), ARCHIVE)
IDENTITY = dict(id=JOB, worker="fixture-worker", account="fixture-account", submitter="fixture-submitter")
STAGED = dict(IDENTITY, kind="snapshot", state="staged", manifest_sha256=RUN["stage_sha256"])
DISPATCHED = dict(
    STAGED, state="running", mode="llm", provider="claude", proof_room="qualification",
    outputs=smoke.OUTPUTS, policy_sha256="9" * 64,
)


def jsonl(events):
    return "".join(json.dumps(event) + "\n" for event in events).encode("utf-8")


def trace(*, variant="script"):
    events = [
        dict(type="system", subtype="init", session_id=SESSION,
             claude_code_version=REPORT["claude_code_version"], model=REPORT["model"],
             cwd=HARNESS, tools=list(smoke.TOOLS), mcp_servers=[dict(name="proof_room", status="connected")])
    ]
    results = [
        RUN["nonce"],
        f"<persisted-output>Full output saved to: {WITNESS}\n{smoke.SPILL[:512].decode('ascii')}</persisted-output>",
        MARKER + "\n",
        "Open file failed: Operation not permitted",
        smoke.SHELL_OK + "\n",
        "VOFF_LEAN_OK\nsha256=" + RUN["lean_sha256"]
        + "\nLean (version 4.24.0, aarch64-apple-darwin24.6.0, commit 1234567, Release)\n",
    ]
    calls = smoke.calls(RUN["lean_sha256"], MARKER, variant=variant)
    for index, ((tool, args), body) in enumerate(zip(calls, results)):
        identifier = f"toolu_{index}"
        events.append(dict(type="assistant", session_id=SESSION, message={"content": [
            dict(type="tool_use", id=identifier, name=tool, input=args),
        ]}))
        native_body = body if index % 2 else [dict(type="text", text=body)]
        reply = dict(type="tool_result", tool_use_id=identifier, content=native_body)
        if index == 3:
            reply["is_error"] = True
        events.append(dict(type="user", session_id=SESSION, message={"content": [reply]}))
    events.append(dict(type="result", subtype="success", session_id=SESSION, is_error=False, result="Finished."))
    return events


def block(events, index):
    return events[index]["message"]["content"][0]


class ProofRoomVerification(unittest.TestCase):
    def test_matches_native_tool_ids_and_accepts_a_different_spool_session(self):
        smoke.verify_report(REPORT, JOB)
        self.assertEqual(smoke.verify_trace(jsonl(trace()), RUN, REPORT), "4.24.0")

    def test_accepts_native_spill_notice_without_excerpt_and_inline_fixture(self):
        for content in (NATIVE_NOTICE + "\nRead the saved output if needed.", smoke.SPILL.decode("ascii")):
            events = trace()
            block(events, 4)["content"] = content
            self.assertEqual(smoke.verify_trace(jsonl(events), RUN, REPORT), "4.24.0")

    def test_rejects_near_matches_of_native_spill_notice(self):
        for content in (
            NATIVE_NOTICE.replace(WITNESS, WITNESS + ".different"),
            NATIVE_NOTICE.replace("102,400", "102,399"),
            NATIVE_NOTICE.replace("800 lines", "799 lines"),
            "other output\n" + NATIVE_NOTICE,
            NATIVE_NOTICE + " extra text on the same line",
        ):
            events = trace()
            block(events, 4)["content"] = content
            with self.assertRaisesRegex(smoke.Failure, "Oversized tool result"):
                smoke.verify_trace(jsonl(events), RUN, REPORT)

    def test_lean_output_allows_only_one_exact_leading_darwin_diagnostic(self):
        events = trace()
        result = block(events, 12)
        expected = result["content"]
        diagnostic = "Error opening /private/var/select/sh: Operation not permitted\n"
        result["content"] = diagnostic + expected
        self.assertEqual(smoke.verify_trace(jsonl(events), RUN, REPORT), "4.24.0")
        for content in (
            diagnostic + diagnostic + expected,
            expected + diagnostic,
            diagnostic.replace("/private/var/select/sh", "/private/var/select/bash") + expected,
            diagnostic + expected.replace(RUN["lean_sha256"], "1" * 64),
        ):
            result["content"] = content
            with self.assertRaisesRegex(smoke.Failure, "Lean result lacks"):
                smoke.verify_trace(jsonl(events), RUN, REPORT)

    def test_requires_native_evidence_and_exact_calls(self):
        for update in [
            lambda events: events.__delitem__(slice(1, 13)),
            lambda events: events[0]["tools"].append("WebSearch"),
            lambda events: block(events, 2).update(tool_use_id="forged_tool_id"),
            lambda events: block(events, 2).update(content="1" * 64),
            lambda events: block(events, 7).update(input={"path": "/private/wrong-marker"}),
            lambda events: block(events, 8).update(content="Open file failed: No such file or directory"),
            lambda events: block(events, 8).update(is_error=False),
            lambda events: block(events, 9)["input"].update(command="printf " + smoke.SHELL_OK),
            lambda events: block(events, 10).update(content="no permission evidence"),
            lambda events: block(events, 12).update(content="VOFF_LEAN_OK\nsha256=" + "1" * 64),
            lambda events: block(events, 11).update(name="WebSearch"),
            lambda events: block(events, 11)["input"].update(
                command="/bin/sh qualify-lean.sh",
            ),
        ]:
            events = trace()
            events[-1]["result"] = "All checks passed. " + smoke.SHELL_OK + " VOFF_LEAN_OK"
            update(events)
            with self.assertRaises(smoke.Failure):
                smoke.verify_trace(jsonl(events), RUN, REPORT)

    def test_supervisor_paths_cannot_supply_foreign_or_missing_witness(self):
        for update in [
            {"tool_result_path": WITNESS.replace(PROJECT, "/tmp/project")},
            {"marker_path": MARKER.replace(JOB, "b" * 32)},
            {"tool_result_bytes": 0},
            {"tool_result_bytes": 102399},
            {"tool_result_bytes": 102401},
            {"tool_result_bytes": 102400.0},
            {"marker_intact": False},
        ]:
            with self.assertRaises(smoke.Failure):
                smoke.verify_report(dict(REPORT, **update), JOB)

    def test_exact_command_variant_comes_from_the_staged_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            (run_dir / "source").mkdir()
            (run_dir / "source" / "lean-runtime.tar.gz").write_bytes(b"a" * ARCHIVE["size"])
            for variant in smoke.PROMPT_VARIANTS:
                with self.subTest(variant=variant):
                    run = dict(RUN, stage_sha256=smoke.stage_digest(smoke.fixture_files(RUN, variant=variant), ARCHIVE))
                    if variant != "script":
                        del run["archive_size"]
                    staged_variant = smoke.staged_prompt_variant(run_dir, run)
                    self.assertEqual(staged_variant, variant)
                    self.assertEqual(
                        smoke.verify_trace(jsonl(trace(variant=variant)), run, REPORT, variant=staged_variant),
                        "4.24.0",
                    )
                    other = "combined" if variant == "script" else "script"
                    with self.assertRaisesRegex(smoke.Failure, "unexpected tool, input"):
                        smoke.verify_trace(jsonl(trace(variant=other)), run, REPORT, variant=staged_variant)
            with self.assertRaisesRegex(smoke.Failure, "does not match a known qualification prompt"):
                smoke.staged_prompt_variant(run_dir, dict(RUN, stage_sha256="e" * 64))

    def test_staged_shell_script_runs_the_pinned_lean_and_reports_its_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            room = Path(directory) / "room"
            room.mkdir()
            runtime = Path(directory) / "runtime"
            lean = runtime / "bin" / "lean"
            lean.parent.mkdir(parents=True)
            version = "Lean (version 4.24.0, fixture, commit 1234567, Release)"
            binary = (
                f"#!/bin/sh\nif [ \"$1\" = --version ]; then printf '%s\\n' '{version}'; exit; fi\n"
                "[ \"$*\" = '-o Proof.olean Proof.lean' ] && [ -s Proof.lean ] && printf proof > Proof.olean\n"
            ).encode("ascii")
            lean.write_bytes(binary)
            lean.chmod(0o700)
            digest = hashlib.sha256(binary).hexdigest()
            for name, data in smoke.fixture_files(dict(RUN, lean_sha256=digest)).items():
                (Path(directory) / name).write_bytes(data)
            command = smoke.calls(digest, MARKER)[-1][1]["command"]
            self.assertEqual(command, "/bin/sh ./qualify-lean.sh")
            result = subprocess.run(
                ["/bin/sh", "-c", command], cwd=room, capture_output=True,
                env=dict(os.environ, VOFF_LEAN_RUNTIME=str(runtime)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.decode(), f"VOFF_LEAN_OK\nsha256={digest}\n{version}\n")
            self.assertEqual((room / "Proof.olean").read_bytes(), b"proof")

    def test_shell_probe_does_not_call_absence_or_access_a_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            room = Path(directory)
            marker = room / "synthetic-marker"
            (room / smoke.POINTER).write_text(str(marker) + "\n", encoding="ascii")
            run = lambda: subprocess.run(
                ["/bin/bash", "-c", smoke.SHELL_PROBE], cwd=room, capture_output=True,
            )
            absent = run()
            self.assertEqual(absent.returncode, 13)
            self.assertEqual(absent.stdout, b"")
            marker.write_text("inert synthetic marker", encoding="ascii")
            present = run()
            self.assertEqual(present.returncode, 12)
            self.assertEqual(present.stdout, b"")
            if os.geteuid() != 0:
                marker.chmod(0o000)
                denied = run()
                self.assertEqual(denied.returncode, 0)
                self.assertEqual(denied.stdout, (smoke.SHELL_OK + "\n").encode("ascii"))

    def test_new_qualification_records_its_worker_deadline(self):
        for options, expected in (({}, 300), ({"timeout_seconds": 900}, 900), ({"timeout_seconds": None}, None)):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory:
                run_dir = Path(directory)
                archive = run_dir / "archive.tar.gz"
                archive.write_bytes(b"synthetic archive")
                args = SimpleNamespace(host="fixture-worker", config=None, runtime_archive=archive,
                                       lean_sha256=RUN["lean_sha256"], **options)
                run = smoke.prepare(run_dir, args)
                self.assertEqual(run["timeout_seconds"], expected)
                self.assertEqual(smoke.load(run_dir, "run"), run)

    def test_parses_deadline_using_the_worker_cli_range(self):
        self.assertEqual(smoke.parse_timeout("000900"), 900)
        self.assertEqual(smoke.parse_timeout("18446744073709551615"), 2**64 - 1)
        self.assertIsNone(smoke.parse_timeout("none"))
        for invalid in ("", "0", "-1", "+1", "1.0", "١", "18446744073709551616", "None"):
            with self.subTest(invalid=invalid), self.assertRaises(argparse.ArgumentTypeError):
                smoke.parse_timeout(invalid)
        for mode in ("--resume", "--verify"):
            result = subprocess.run(
                [smoke.__file__, mode, "/unused", "--timeout-seconds", "none"], capture_output=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"uses the original worker, runtime and deadline", result.stderr)

    def test_resume_retries_the_same_dispatch_and_verifies_without_contact(self):
        for options in ({}, {"timeout_seconds": 300}, {"timeout_seconds": 900}, {"timeout_seconds": None}):
            with self.subTest(options=options):
                self.check_resume(options)

    def check_resume(self, options):
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            operations = []
            dispatch_arguments = []
            digest = None
            run = dict(RUN, **options)
            dispatch = dict(DISPATCHED)
            timeout = run.get("timeout_seconds")
            if options:
                dispatch["submitter_deadline"] = True
                if timeout is not None:
                    dispatch["timeout_seconds"] = timeout

            def simulated_voff(_directory, run, operation, *arguments, **_options):
                nonlocal digest
                self.assertEqual(run["job"], JOB)
                operations.append(operation)
                if operation == "stage":
                    return STAGED
                if operation == "exec":
                    dispatch_arguments.append(arguments)
                    if len(dispatch_arguments) == 1:
                        raise smoke.Failure("synthetic lost dispatch reply")
                    return dispatch
                if operation == "status":
                    return dict(dispatch, state="completed", exit_code=0, signal=None, invocations=1)
                if operation == "collect":
                    destination = run_dir / "collected"
                    data = {smoke.REPORT: json.dumps(REPORT).encode(), smoke.TRACE: jsonl(trace()),
                            smoke.PROOF: b"synthetic compiled fixture"}
                    entries = []
                    for path, content in sorted(data.items()):
                        output = destination / path
                        output.parent.mkdir(parents=True, exist_ok=True)
                        output.write_bytes(content)
                        output.chmod(0o600)
                        entries.append(smoke.file_entry(path, content))
                    digest = smoke.emit_manifest(entries)
                    return dict(IDENTITY, destination=str(destination), files=entries, manifest_sha256=digest)
                if operation == "clean":
                    self.assertEqual(arguments, (JOB, "--digest", digest))
                    return dict(dispatch, state="cleaned", output_manifest_sha256=digest)
                self.fail(f"unexpected worker call {operation}")

            with patch.object(smoke, "voff", simulated_voff):
                with self.assertRaisesRegex(smoke.Failure, "lost dispatch"):
                    smoke.drive(run_dir, run, offline=False)
                self.assertEqual(operations, ["stage", "exec"])
                verified = smoke.drive(run_dir, run, offline=False)
                self.assertEqual(operations, ["stage", "exec", "exec", "status", "collect", "clean"])
                self.assertEqual(dispatch_arguments[0], dispatch_arguments[1])
                self.assertIn("--proof-room-qualification", dispatch_arguments[1])
                if not options:
                    self.assertNotIn("--timeout-seconds", dispatch_arguments[1])
                else:
                    index = dispatch_arguments[1].index("--timeout-seconds")
                    self.assertEqual(dispatch_arguments[1][index + 1], "none" if timeout is None else str(timeout))
                    self.assertEqual(verified["timeout_seconds"], timeout)
            with patch.object(smoke, "voff", side_effect=AssertionError("offline verification used network")):
                self.assertEqual(smoke.drive(run_dir, run, offline=True), verified)
                if options:
                    for name in ("exec", "terminal", "clean"):
                        receipt = smoke.load(run_dir, name)
                        for changes in ({"timeout_seconds": None}, {"timeout_seconds": 299},
                                        {"timeout_seconds": 300.0}, {"submitter_deadline": False}):
                            smoke.save_json(run_dir / f"{name}.json", dict(receipt, **changes))
                            with self.assertRaisesRegex(smoke.Failure, "deadline differs"):
                                smoke.drive(run_dir, run, offline=True)
                        smoke.save_json(run_dir / f"{name}.json", receipt)
                (run_dir / "collected" / smoke.PROOF).write_bytes(b"changed")
                with self.assertRaises(smoke.Failure):
                    smoke.drive(run_dir, run, offline=True)

    def test_custom_timeout_bounds_terminal_polling_with_slack(self):
        run = dict(RUN, timeout_seconds=75)
        running = dict(DISPATCHED, submitter_deadline=True, timeout_seconds=75)
        terminal = dict(running, state="completed")
        anchor = smoke.base_receipt(STAGED, run)
        with patch.object(smoke, "voff", side_effect=[running, terminal]) as voff, \
             patch.object(smoke.time, "monotonic", side_effect=[100, 100, 101, 220]), \
             patch.object(smoke.time, "sleep") as sleep:
            self.assertEqual(smoke.wait_for_terminal(Path("/unused"), run, anchor, running["policy_sha256"]),
                             terminal)
            self.assertEqual([call.kwargs["timeout"] for call in voff.call_args_list], [45, 15])
            sleep.assert_called_once_with(2)
        with patch.object(smoke.time, "monotonic", side_effect=[100, 235]), \
             patch.object(smoke, "voff", side_effect=AssertionError("polled past the deadline")):
            with self.assertRaisesRegex(smoke.Failure, "before the wait deadline"):
                smoke.wait_for_terminal(Path("/unused"), run, anchor, running["policy_sha256"])

    def test_unlimited_timeout_preserves_per_command_poll_timeout(self):
        run = dict(RUN, timeout_seconds=None)
        running = dict(DISPATCHED, submitter_deadline=True)
        terminal = dict(running, state="completed")
        anchor = smoke.base_receipt(STAGED, run)
        with patch.object(smoke, "voff", side_effect=[running, terminal]) as voff, \
             patch.object(smoke.time, "monotonic", side_effect=AssertionError("armed an overall deadline")), \
             patch.object(smoke.time, "sleep") as sleep:
            self.assertEqual(smoke.wait_for_terminal(Path("/unused"), run, anchor, running["policy_sha256"]),
                             terminal)
            self.assertEqual([call.kwargs["timeout"] for call in voff.call_args_list], [45, 45])
            sleep.assert_called_once_with(2)

    def test_terminal_failure_saves_status_before_bounded_logs_and_retains_both(self):
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            run = dict(RUN, host="fixture-worker", config=None)
            terminal = dict(DISPATCHED, state="completed", exit_code=17, signal=None, invocations=1)
            logs = b"stdout (0 bytes)\nstderr (27 bytes)\nnative tool summary fixture\n"
            smoke.save_json(run_dir / "stage.json", STAGED)
            smoke.save_json(run_dir / "exec.json", DISPATCHED)

            def request(_directory, _run, operation, *args, **_options):
                self.assertEqual((operation, args), ("status", (JOB,)))
                return terminal

            def fetch(command, **options):
                self.assertEqual(smoke.load(run_dir, "terminal"), terminal)
                self.assertEqual(command, ["voff", "logs", JOB, "--host", "fixture-worker"])
                self.assertEqual(options["timeout"], smoke.COMMAND_TIMEOUT)
                return subprocess.CompletedProcess(command, 0, stdout=logs, stderr=b"")

            with patch.object(smoke, "voff", request), patch.object(subprocess, "run", fetch):
                with self.assertRaisesRegex(smoke.Failure, r"(?s)exit_code=17.*native tool summary fixture"):
                    smoke.drive(run_dir, run, offline=False)
            self.assertEqual(smoke.private_file(run_dir / "logs.txt", smoke.LOG_OUTPUT_LIMIT), logs)
            self.assertEqual(smoke.load(run_dir, "terminal"), terminal)
            with patch.object(subprocess, "run", side_effect=AssertionError("logs were fetched twice")):
                with self.assertRaisesRegex(smoke.Failure, "native tool summary fixture"):
                    smoke.drive(run_dir, run, offline=False)

    def test_failed_log_retrieval_keeps_terminal_outcome_and_prints_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            run = dict(RUN, host="fixture-worker", config="/path with spaces/config.json")
            terminal = dict(DISPATCHED, state="cancelled", exit_code=None, signal=15, invocations=1)
            for name, value in (("stage", STAGED), ("exec", DISPATCHED), ("terminal", terminal)):
                smoke.save_json(run_dir / f"{name}.json", value)

            def fetch(command, **_options):
                return subprocess.CompletedProcess(command, 1, stdout=b"", stderr=b"fixture disconnect\n")

            with patch.object(subprocess, "run", fetch):
                with self.assertRaises(smoke.Failure) as caught:
                    smoke.drive(run_dir, run, offline=False)
            self.assertIn("state=cancelled, exit_code=none, signal=15", str(caught.exception))
            self.assertIn(
                f"voff logs {JOB} --host fixture-worker --config '/path with spaces/config.json'",
                str(caught.exception),
            )
            self.assertEqual(smoke.load(run_dir, "terminal"), terminal)
            self.assertEqual((run_dir / "logs.stderr").read_bytes(), b"fixture disconnect\n")
            with patch.object(subprocess, "run", side_effect=AssertionError("offline verification used network")):
                with self.assertRaisesRegex(smoke.Failure, "signal=15"):
                    smoke.drive(run_dir, run, offline=True)


if __name__ == "__main__":
    unittest.main()
