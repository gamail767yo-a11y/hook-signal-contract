"""Actual own benign local Python subprocess acceptance; no real hook or agent."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hook_signal_gate import local_diagnostic as d
from hook_signal_gate.capture import parse_capture
from hook_signal_gate.policy import predict_signal
from hook_signal_gate.selection import load_bundle


@unittest.skipUnless(os.name=="posix" and sys.platform in ("linux","darwin"),
                     "local harness supports only POSIX macOS/Linux")
class LocalDiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Actual subprocesses; no mock model/provider/network.
        cls.runs=d.run_all()
        cls.by={x.report["scenario"]:x for x in cls.runs}

    def test_nine_actual_worker_processes_reaped_and_pipe_counts_honest(self):
        self.assertEqual(tuple(self.by),d.SCENARIOS)
        for name,run in self.by.items():
            with self.subTest(name=name):
                p=run.report["local_process"]
                self.assertTrue(p["launched"] and p["reaped"] and p["pipes_closed"])
                self.assertGreaterEqual(p["elapsed_ms"],0)
                self.assertLessEqual(p["elapsed_ms"],p["timeout_ms"]+1100)
                self.assertEqual(sha256(run.capture_bytes).hexdigest(),run.selection["capture_sha256"])
                cap=parse_capture(run.capture_bytes)
                self.assertEqual(cap.status,"valid")
                self.assertEqual(cap.process.state,p["capture_state"])
                self.assertEqual(cap.timing.started_ms,p["started_ms"])
                self.assertEqual(cap.timing.ended_ms,p["ended_ms"])
                for side in ("stdout","stderr"):
                    m=getattr(cap,side)
                    self.assertEqual(m.observed_bytes,p[side]["captured_bytes"])
                    self.assertEqual(m.total_bytes,p[side]["total_bytes"])
                    self.assertEqual(m.truncated,p[side]["truncated"])
                self.assertEqual(run.selection["binding"]["artifact_sha256"],d._WORKER_SHA256)
                timeline=run.report["timeline"]
                self.assertEqual([x["sequence"] for x in timeline],list(range(1,len(timeline)+1)))
                self.assertEqual([x["elapsed_ms"] for x in timeline],sorted(x["elapsed_ms"] for x in timeline))
                self.assertIs(run.report["actual_real_hook_observed"],False)
                self.assertIs(run.report["actual_agent_observed"],False)
                self.assertEqual(run.report["actual_delivery"],"unknown")
                self.assertEqual(run.report["model_comprehension"],"unknown")
                self.assertFalse(run.report["action_authorized"])

    def test_stderr_exit0_is_actual_bytes_not_modeled_delivery(self):
        r=self.by["stderr-exit0"].report
        self.assertEqual(r["local_process"]["returncode"],0)
        self.assertEqual(r["local_process"]["stdout"]["total_bytes"],0)
        self.assertGreater(r["local_process"]["stderr"]["captured_bytes"],0)
        self.assertEqual(r["synthetic_evidence"]["policy_status"],"not_routed")
        self.assertEqual(r["synthetic_evidence"]["observed_route_count"],0)
        self.assertFalse(r["collector_matched"])
        self.assertEqual(r["synthetic_evidence"]["verdict"],"HOLD")

    def test_actual_structured_user_and_exit2_routes_distinct_only_synthetic(self):
        for name,dst,code in (("structured-context","model_context",0),("user-warning","user_warning",0),
                              ("exit2-feedback","model_feedback",2)):
            r=self.by[name].report
            s=r["synthetic_evidence"]
            self.assertEqual(r["local_process"]["returncode"],code)
            self.assertTrue(r["collector_matched"])
            self.assertEqual(s["observed_route"]["destination"],dst)
            self.assertTrue(s["host_observed_fixture"])
            self.assertEqual(s["verdict"],"PASS")
            self.assertEqual(s["actual_delivery"],"unknown")
            self.assertEqual(s["model_comprehension"],"unknown")
            self.assertFalse(s["host_authenticated"])
            self.assertFalse(s["enforcement_verified"])

    def test_actual_timeout_killed_own_child_and_reaped_no_synthetic_receipt(self):
        run=self.by["timeout"];p=run.report["local_process"]
        self.assertEqual(p["capture_state"],"timeout")
        self.assertGreaterEqual(p["elapsed_ms"],p["timeout_ms"])
        self.assertTrue(p["killed_by_harness"] and p["reaped"] and p["pipes_closed"])
        self.assertLess(p["returncode"],0)
        self.assertIsNone(parse_capture(run.capture_bytes).process.exit_code)
        self.assertIsNone(run.host_receipt_bytes)
        self.assertEqual(run.report["synthetic_evidence"]["verdict"],"HOLD")

    def test_actual_truncation_preserves_known_totals_and_separate_stderr(self):
        run=self.by["truncation"];p=run.report["local_process"]
        self.assertEqual(p["stdout"]["captured_bytes"],d.CAPTURE_BYTES)
        self.assertEqual(p["stdout"]["bytes_read"],24576)
        self.assertEqual(p["stdout"]["total_bytes"],24576)
        self.assertTrue(p["stdout"]["truncated"])
        self.assertGreater(p["stderr"]["total_bytes"],0)
        self.assertFalse(p["stderr"]["truncated"])
        self.assertEqual(run.report["synthetic_evidence"]["reason"],"capture_truncated")
        self.assertIsNone(run.host_receipt_bytes)

    def test_actual_invalid_json_holds_even_exit0(self):
        run=self.by["invalid-json"]
        self.assertEqual(run.report["local_process"]["returncode"],0)
        self.assertEqual(run.report["synthetic_evidence"]["policy_status"],"unknown")
        self.assertIsNone(run.host_receipt_bytes)

    def test_dupe_and_stale_are_actual_attempt_history_and_monotonic_wait(self):
        dupe=self.by["duplicate"].report
        self.assertEqual([a["accepted"] for a in dupe["receipt_attempts"]],[True,False])
        self.assertEqual(dupe["synthetic_evidence"]["reason"],"receipt_replayed")
        self.assertEqual(dupe["receipt_history_replay"],"rerun_local_fixture")
        self.assertFalse(dupe["synthetic_evidence"]["host_observed_fixture"])
        stale=self.by["stale"]
        self.assertEqual([a["accepted"] for a in stale.report["receipt_attempts"]],[True])
        self.assertEqual(stale.report["synthetic_evidence"]["reason"],"receipt_stale")
        slot=next(e for e in stale.selection["events"] if e["kind"]=="host_observation_slot")
        observed=next(x for x in stale.report["timeline"] if x["kind"]=="receipt_age_elapsed")
        self.assertGreater(observed["elapsed_ms"]-slot["observed_at_ms"],d.RECEIPT_AGE_MS)
        self.assertFalse(stale.report["synthetic_evidence"]["host_observed_fixture"])

    def test_unknown_scenario_or_worker_sha_change_never_spawns(self):
        with patch.object(d.subprocess,"Popen") as spawn:
            for bad in ("structured-context; arbitrary",["timeout"],None,"/tmp/hook","all"):
                with self.assertRaisesRegex(d.DiagnosticError,"unknown_local_fixture"):
                    d.run_scenario(bad)
            with patch.object(d,"_WORKER_SHA256","0"*64):
                with self.assertRaisesRegex(d.DiagnosticError,"fixture_worker_identity_mismatch"):
                    d.run_scenario("structured-context")
            self.assertFalse(spawn.called)

    def test_actual_spawn_fixed_verified_bytes_minimal_environment_and_temp_cwd(self):
        real=subprocess.Popen;calls=[]
        def witness(args,**kwargs):
            calls.append((args,kwargs))
            return real(args,**kwargs)
        with patch.dict(os.environ,{"INERT_FAKE_SECRET":"must-not-inherit"}),patch.object(d.subprocess,"Popen",side_effect=witness):
            run=d.run_scenario("stderr-exit0")
        self.assertEqual(len(calls),1)
        args,kw=calls[0]
        self.assertEqual(args[:5],[sys.executable,"-I","-S","-B","-c"])
        self.assertEqual(sha256(args[5].encode("ascii")).hexdigest(),d._WORKER_SHA256)
        self.assertEqual(args[6],"stderr-exit0");self.assertEqual(len(args),7)
        self.assertIs(kw["shell"],False);self.assertIs(kw["close_fds"],True)
        self.assertEqual(kw["stdin"],subprocess.DEVNULL)
        self.assertEqual(kw["env"],{"LANG":"C","LC_ALL":"C"})
        self.assertFalse(Path(kw["cwd"]).exists())
        self.assertTrue(run.report["local_process"]["reaped"])

    def test_actual_output_hard_read_limit_kills_and_does_not_fake_total(self):
        # Smaller internal test guard, still a fixed benign worker.
        with patch.object(d,"MAX_STREAM_READ",1000):
            run=d.run_scenario("truncation")
        p=run.report["local_process"]
        self.assertTrue(p["output_budget_exhausted"] and p["reaped"] and p["pipes_closed"])
        self.assertEqual(p["stdout"]["bytes_read"],1000)
        self.assertIsNone(p["stdout"]["total_bytes"])
        self.assertTrue(p["stdout"]["truncated"])
        self.assertEqual(p["capture_state"],"unknown")
        self.assertIsNone(run.host_receipt_bytes)

    def test_launch_failure_is_not_observed_child(self):
        with patch.object(d.subprocess,"Popen",side_effect=OSError("inert secret text")):
            r=d.run_scenario("stderr-exit0").report
        self.assertFalse(r["local_process"]["launched"])
        self.assertFalse(r["local_process"]["reaped"])
        self.assertEqual(r["local_process"]["capture_state"],"launch_error")
        self.assertEqual(r["synthetic_evidence"]["verdict"],"HOLD")
        self.assertNotIn("inert secret text",json.dumps(r))

    def test_independent_collector_does_not_derive_receipt_from_predictor(self):
        orig=predict_signal
        def deny(*a,**kw):
            r=orig(*a,**kw)
            return replace(r,status="not_routed",reason="no_modeled_signal",routes=())
        with patch("hook_signal_gate.policy.predict_signal",side_effect=deny):
            run=d.run_scenario("structured-context")
        self.assertTrue(run.report["collector_matched"])
        self.assertIsNotNone(run.host_receipt_bytes)
        self.assertFalse(run.report["receipt_attempts"][0]["accepted"])
        self.assertFalse(run.report["synthetic_evidence"]["host_observed_fixture"])
        # Corrupt own observed bytes; collector cannot report expected text.
        src=d._observe_worker("structured-context",d._Clock())
        changed=replace(src,stdout=d.StreamObservation(b"changed",7,7,False))
        self.assertIsNone(d._collect_known_output(changed))

    def test_fresh_output_manifest_and_no_raw_logs_in_static_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"diagnostics"
            result=d.export_diagnostic(self.runs,out)
            self.assertEqual(result["scenario_count"],9)
            manifest=json.loads((out/"manifest.json").read_bytes())
            self.assertEqual(result["manifest_sha256"],sha256((out/"manifest.json").read_bytes()).hexdigest())
            for name,record in manifest["files"].items():
                blob=(out/name).read_bytes()
                self.assertEqual(record,{"sha256":sha256(blob).hexdigest(),"size_bytes":len(blob)})
            html=(out/"timeline.html").read_text()
            self.assertIn("Actual local process",html)
            self.assertIn("Synthetic witness",html)
            self.assertIn("UNKNOWN",html)
            self.assertNotIn("<script",html)
            self.assertNotIn("https://",html)
            self.assertNotIn("local synthetic context A",html)
            p=out/"structured-context"
            select=(p/"selection.json").read_bytes()
            dec,cap,receipt=load_bundle(p/"selection.json",sha256(select).hexdigest(),p/"capture.json",p/"host-receipt.json")
            self.assertEqual(dec["capture_sha256"],sha256(cap).hexdigest())
            self.assertIsNotNone(receipt)
            before=(out/"manifest.json").read_bytes()
            with self.assertRaisesRegex(d.DiagnosticError,"local_diagnostic_output_not_fresh"):
                d.export_diagnostic(self.runs,out)
            self.assertEqual((out/"manifest.json").read_bytes(),before)

    def test_html_fixed_projection_escapes_timeline_text(self):
        run=self.by["structured-context"];report=deepcopy(run.report)
        report["timeline"][0]["detail"]="<script>inert</script>"
        html=d.render_timeline((replace(run,report=report),))
        self.assertNotIn("<script>",html)
        self.assertIn("&lt;script&gt;inert&lt;/script&gt;",html)

    def test_real_cli_entrypoint_generates_pair_and_rejects_arbitrary_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst=Path(tmp)/"output"
            result=subprocess.run([sys.executable,"-B","-m","hook_signal_gate","demo-capture",
                                   "--scenario","structured-context","--output",str(dst)],
                                  capture_output=True,text=True,timeout=10,check=False)
            self.assertEqual(result.returncode,0,result.stderr)
            wire=json.loads(result.stdout)
            self.assertTrue(wire["runs"][0]["local_process"]["reaped"])
            self.assertEqual(wire["runs"][0]["synthetic_evidence"]["verdict"],"PASS")
            self.assertTrue((dst/"diagnostic.json").is_file() and (dst/"timeline.html").is_file())
            bad=subprocess.run([sys.executable,"-B","-m","hook_signal_gate","demo-capture",
                                "--scenario","/tmp/external-script"],capture_output=True,text=True,timeout=5,check=False)
            self.assertNotEqual(bad.returncode,0)

if __name__=="__main__":unittest.main()
