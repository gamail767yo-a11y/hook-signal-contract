from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hook_signal_gate.inspect_output import inspect_files, render_report, LIMIT


class SelectedOutputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stdout = self.root / "private stdout.log"
        self.stderr = self.root / "private stderr.log"
        self.stdout.write_bytes(b"")
        self.stderr.write_bytes(b"")

    def report(self, stdout=b"", stderr=b"", **changes):
        self.stdout.write_bytes(stdout)
        self.stderr.write_bytes(stderr)
        args = dict(sanitized=True, complete=True, event="PostToolUse", mode="sync",
                    exit_code=0, expected="model_context")
        args.update(changes)
        report, code = inspect_files(self.stdout, self.stderr, **args)
        self.assertEqual(report["actual_delivery"], "unknown")
        self.assertEqual(report["actual_execution"], "unknown")
        self.assertEqual(report["model_comprehension"], "unknown")
        self.assertIs(report["actual_receipt_observed"], False)
        self.assertIs(report["authorization_granted"], False)
        self.assertIs(report["capture_authenticated"], False)
        return report, code

    def test_selected_user_warning_mismatch(self):
        report, code = self.report(b'{"systemMessage":"PRIVATE_WARNING"}')
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "eligible_signal")
        self.assertFalse(report["expected_destination_modeled"])
        self.assertEqual(report["modeled_routes"][0]["destination"], "user_warning")
        self.assertNotIn("PRIVATE_WARNING", json.dumps(report))

    def test_context_matches_and_dual_routes(self):
        report, code = self.report(b'{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"hello"},"systemMessage":"warning"}')
        self.assertEqual(code, 0)
        self.assertTrue(report["expected_destination_modeled"])
        self.assertEqual({r["destination"] for r in report["modeled_routes"]}, {"model_context", "user_warning"})

    def test_exit_zero_stderr_and_plain(self):
        report, _ = self.report(stderr=b"warning")
        self.assertEqual(report["reason"], "exit0_stderr_not_routed")
        self.assertFalse(report["expected_destination_modeled"])
        self.assertEqual(report["modeled_routes"], [])
        report, _ = self.report(stdout=b"hello")
        self.assertEqual(report["reason"], "exit0_plain_stdout_not_routed")

    def test_exit_two_feedback_and_mixed(self):
        report, code = self.report(stderr=b"feedback", stdout=b"  \n",
                                   exit_code=2, expected="model_feedback")
        self.assertEqual(code, 0)
        self.assertTrue(report["expected_destination_modeled"])
        self.assertEqual(report["modeled_routes"][0]["destination"], "model_feedback")
        report, _ = self.report(b'{"systemMessage":"warning"}', b"feedback", exit_code=2)
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["expected_destination_modeled"])

    def test_unknown_incomplete_unsupported_event_mode_state(self):
        for kwargs, reason in [
            (dict(complete=False), "capture_incomplete"),
            (dict(event="PreToolUse"), "event_not_modeled"),
            (dict(mode="async"), "async_not_modeled"),
            (dict(exit_code=None), "process_not_completed"),
            (dict(exit_code=None,state="timeout"), "process_not_completed"),
            (dict(exit_code=3), "exit_not_modeled"),
        ]:
            with self.subTest(kwargs=kwargs):
                report, code = self.report(b'{"systemMessage":"warning"}', **kwargs)
                self.assertEqual(code, 0)
                self.assertEqual(report["reason"], reason)
                self.assertEqual(report["status"], "unknown")
                self.assertIsNone(report["expected_destination_modeled"])

    def test_malformed_binary_duplicate_unknown_control_fields(self):
        outputs = [
            b'{"systemMessage":"one","systemMessage":"two"}',
            b'{"systemMessage":"one"}{"systemMessage":"two"}',
            b'log\n{"systemMessage":"warning"}',
            b'{"systemMessage":"-","continue":true}',
            b'{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"bad"}}',
            b'{"unknown":"anything"}',
            b'{"systemMessage":"unterminated',
            b'{"systemMessage":"\\ud800"}',
            b'{"systemMessage":"ok","value":NaN}',
            b'{"systemMessage":'+b'['*20+b'1'+b']'*20+b'}',
            b'\xff\xfe',
        ]
        for value in outputs:
            with self.subTest(value=value[:32]):
                report, code = self.report(value)
                self.assertEqual(code, 0)
                self.assertEqual(report["status"], "unknown")
                self.assertEqual(report["modeled_routes"], [])
        report, code = self.report(b'{"systemMessage":"warning"}', b'\xff')
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "unknown")

    def test_signal_size_limit(self):
        report, code = self.report(json.dumps({"systemMessage":"x"*10001}).encode())
        self.assertEqual(code, 0)
        self.assertEqual(report["reason"],"signal_limit_or_invalid")

    def test_absence_sanitized_blocks_before_read(self):
        self.stdout.write_bytes(b"PRIVATE")
        with patch("hook_signal_gate.inspect_output._read_selected",
                   side_effect=AssertionError("must not open")):
            report, code = inspect_files(self.stdout, self.stderr, sanitized=False,
                 complete=True,event="PostToolUse",mode="sync",exit_code=0)
        self.assertEqual(code, 2)
        self.assertFalse(report["selected_streams_read"])

    def test_bad_declared_values_no_read(self):
        for kwargs in (dict(exit_code=-1),dict(exit_code=True),dict(state="timeout"),
                       dict(expected="PRIVATE"),dict(mode="PRIVATE"),dict(event=None),
                       dict(complete="true")):
            with self.subTest(kwargs=kwargs):
                with patch("hook_signal_gate.inspect_output._read_selected",
                           side_effect=AssertionError("must not open")):
                    report, code = self.report(**kwargs)
                self.assertEqual(code, 2)
                self.assertEqual(report["reason"],"invalid_declarations")
                self.assertNotIn("PRIVATE", json.dumps(report))

    def test_reject_oversized_and_same_file(self):
        report, code = self.report(b"x"*(LIMIT+1))
        self.assertEqual(code, 2)
        self.assertFalse(report["selected_streams_read"])
        self.stdout.write_bytes(b"")
        report, code = inspect_files(self.stdout,self.stdout,sanitized=True, complete=True,
                      event="PostToolUse",mode="sync",exit_code=0)
        self.assertEqual(code, 2)
        self.assertEqual(report["reason"],"same_selected_file")

    def test_fifo_symlink_directory_missing_rejected(self):
        targets=[self.root,self.root/"missing"]
        symlink = self.root/"symlink"
        symlink.symlink_to(self.stdout)
        targets.append(symlink)
        fifo = self.root/"fifo"
        os.mkfifo(fifo)
        targets.append(fifo)
        for t in targets:
            with self.subTest(target=t.name):
                report, code = inspect_files(t,self.stderr,sanitized=True,complete=True,
                        event="PostToolUse",mode="sync",exit_code=0)
                self.assertEqual(code, 2)
                self.assertFalse(report["selected_streams_read"])
                self.assertNotIn(str(t), json.dumps(report))

    def test_hardlinked_streams_rejected(self):
        self.stderr.unlink()
        os.link(self.stdout, self.stderr)
        report, code = inspect_files(self.stdout,self.stderr,sanitized=True,complete=True,
                     event="PostToolUse",mode="sync",exit_code=0)
        self.assertEqual(code, 2)
        self.assertEqual(report["reason"],"same_selected_file")

    def test_declared_unknown_unmodeled_event_is_not_echoed(self):
        report, _ = self.report(b'{"systemMessage":"warning"}', event="<private>/path")
        self.assertEqual(report["declared"]["event"],"unmodeled")
        self.assertNotIn("<private>",json.dumps(report))

    def test_html_has_no_private_text_or_network_code(self):
        report, _ = self.report(b'{"systemMessage":"<script>PRIVATE_PAYLOAD</script>"}')
        html = render_report(report)
        self.assertNotIn("PRIVATE_PAYLOAD", html)
        self.assertNotIn("private stdout", html)
        self.assertNotIn("<script",html)
        self.assertNotIn("https://",html)
        self.assertIn("Actual delivery",html)
        self.assertIn("UNKNOWN",html)

    def test_checked_example_reports_match_current_cli(self):
        root=Path(__file__).resolve().parents[1]
        examples=root/"examples"/"selected-output"
        command=[sys.executable,"-B","-m","hook_signal_gate","inspect-output",
           "--stderr",str(examples/"empty.stderr"),"--event","PostToolUse",
           "--mode","sync","--exit-code","0","--complete","--sanitized","--expect","model_context"]
        for name in ("warning","context"):
            run=subprocess.run(command+["--stdout",str(examples/(name+".stdout"))],
                               cwd=root,capture_output=True,check=True,timeout=10)
            self.assertEqual(run.stdout,(examples/(name+"-report.json")).read_bytes())
        html=subprocess.run(command+["--stdout",str(examples/"warning.stdout"),"--format","html"],
                            cwd=root,capture_output=True,check=True,timeout=10)
        self.assertEqual(html.stdout,(examples/"warning-report.html").read_bytes())

    def test_read_time_mutation_returns_unknown(self):
        from hook_signal_gate import inspect_output
        original=inspect_output.os.fstat
        calls=0
        def changed(fd):
            nonlocal calls
            calls+=1
            r=original(fd)
            if calls==2:
                # Supply changed metadata for the after-read sample.
                from types import SimpleNamespace
                return SimpleNamespace(st_dev=r.st_dev,st_ino=r.st_ino,
                    st_size=r.st_size,st_mode=r.st_mode,st_mtime_ns=r.st_mtime_ns+1,
                    st_ctime_ns=r.st_ctime_ns)
            return r
        self.stdout.write_bytes(b"selected")
        with patch("hook_signal_gate.inspect_output.os.fstat",side_effect=changed):
            report,code=inspect_files(self.stdout,self.stderr,sanitized=True,complete=True,
                        event="PostToolUse",mode="sync",exit_code=0)
        self.assertEqual(code,2)
        self.assertEqual(report["reason"],"selected_file_changed")
        self.assertFalse(report["selected_streams_read"])

    def test_subprocess_cli_user_entry(self):
        self.stdout.write_bytes(b'{"systemMessage":"PRIVATE_PAYLOAD"}')
        command = [sys.executable,"-B","-m","hook_signal_gate","inspect-output",
           "--stdout",str(self.stdout),"--stderr",str(self.stderr),"--event","PostToolUse",
           "--mode","sync","--exit-code","0","--complete","--sanitized","--expect","model_context"]
        run = subprocess.run(command, capture_output=True, check=True, timeout=10)
        value = json.loads(run.stdout)
        self.assertFalse(value["expected_destination_modeled"])
        self.assertEqual(value["actual_delivery"],"unknown")
        self.assertNotIn(b"PRIVATE_PAYLOAD",run.stdout+run.stderr)
        html = subprocess.run(command+["--format","html"], capture_output=True,check=True,timeout=10)
        self.assertIn(b"UNKNOWN",html.stdout)
        self.assertNotIn(b"PRIVATE_PAYLOAD",html.stdout+html.stderr)


if __name__ == "__main__":
    unittest.main()
