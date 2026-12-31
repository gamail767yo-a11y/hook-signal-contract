import copy
import base64
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from collections import Counter

from hook_signal_gate import capture,lifecycle,policy,evidence
from hook_signal_gate.coordinator import diagnose,IntegrationError
from hook_signal_gate.fixtures import SCENARIOS,sha,canonical_json,SIGNAL,INERT,WARNING
from hook_signal_gate.selection import fixture_bundle,lifecycle_sha

ROOT=Path(__file__).resolve().parents[1]
KEY=b"test-only-hook-alias-key".ljust(32,b"!")
def demo(s):return diagnose(*fixture_bundle(s),alias_key=KEY)
def cli(*a):
    p=subprocess.run([sys.executable,"-m","hook_signal_gate",*a],cwd=ROOT,capture_output=True,text=True,timeout=12)
    return p.returncode,json.loads(p.stdout)

class CompositionTest(unittest.TestCase):
    def assert_no_authority(self,r):
        for k in ("authorized","live_ready","actual_host_observed"):self.assertIs(r[k],False)
        self.assertEqual(r["model_comprehension"],"UNKNOWN")
        e=r["evidence"]
        self.assertIs(e["simulated"],True)
        self.assertEqual(e["actual_delivery"],"unknown");self.assertEqual(e["model_comprehension"],"unknown")
        for k in ("host_authenticated","source_authenticated","action_authorized","enforcement_verified","live_ready"):
            self.assertIs(e[k],False)

    def test_actual_all_selected_synthetic_scenarios(self):
        outcomes={"stderr-exit0":"NOT_ROUTED","completed-no-output":"NOT_ROUTED",
                  "modeled-context":"PREDICTED_ONLY","observed-synthetic":"OBSERVED_SYNTHETIC","missing-receipt":"PREDICTED_ONLY",
                  "user-message-only":"PREDICTED_ONLY","exit2-feedback":"PREDICTED_ONLY","inert-instruction":"PREDICTED_ONLY",
                  "async-pending":"PENDING"}
        results=Counter()
        for s in SCENARIOS:
            with self.subTest(s=s):
                r=demo(s);self.assert_no_authority(r);expect=outcomes.get(s,"HOLD");self.assertEqual(r["status"],expect)
                e=r["evidence"];results[expect]+=1
                self.assertIs(e["host_observed_fixture"],s=="observed-synthetic")
                self.assertEqual(e["verdict"],"PASS" if s=="observed-synthetic" else "HOLD")
                self.assertEqual(e["observed_route_count"],1 if s=="observed-synthetic" else 0)
                self.assertEqual(len(e["predicted_routes"]),e["predicted_route_count"])
        self.assertEqual(results,{"OBSERVED_SYNTHETIC":1,"PREDICTED_ONLY":5,"NOT_ROUTED":2,"PENDING":1,"HOLD":20})

    def test_registration_ran_emitted_prediction_observation_not_same(self):
        r=demo("registered-only");e=r["evidence"]
        self.assertTrue(e["registered"]);self.assertFalse(e["started"]);self.assertFalse(e["ran"]);self.assertFalse(e["emitted"])
        r=demo("completed-no-output");e=r["evidence"]
        self.assertTrue(e["registered"]);self.assertTrue(e["started"]);self.assertTrue(e["ran"]);self.assertFalse(e["emitted"])
        r=demo("stderr-exit0");e=r["evidence"]
        self.assertTrue(e["ran"]);self.assertTrue(e["emitted"]);self.assertEqual(r["capture"]["exit_code"],0)
        self.assertEqual(r["capture"]["stdout"]["observed_bytes"],0)
        self.assertGreater(r["capture"]["stderr"]["observed_bytes"],0)
        self.assertEqual(r["protocol"]["status"],"not_routed");self.assertEqual(r["protocol"]["routes"],[]);self.assertIsNone(e["observed_route"])
        r=demo("modeled-context");e=r["evidence"]
        self.assertEqual(e["predicted_route_count"],1);self.assertEqual(e["observed_route_count"],0)
        self.assertEqual(r["protocol"]["routes"][0]["destination"],"model_context")
        r=demo("observed-synthetic");e=r["evidence"]
        self.assertEqual(e["observed_route_count"],1);self.assertTrue(e["host_observed_fixture"]);self.assertTrue(e["receipt_alias"])
        self.assert_no_authority(r)

    def test_protocol_subset_and_captures(self):
        failures={"wrong-event":"event_mismatch","malformed-json":"malformed_output","multiple-json":"multiple_output",
                  "truncated-output":"capture_incomplete","output-cap":"capture_invalid","protocol-preview-cap":"signal_limit_or_invalid",
                  "unknown-version":"capture_unsupported","nonfinite-json":"malformed_output","unsupported-control":"unsupported_control_fields",
                  "unmodeled-event":"event_not_modeled"}
        for s,reason in failures.items():
            r=demo(s);self.assertEqual(r["protocol"]["reason"],reason);self.assertEqual(r["protocol"]["routes"],[])
            self.assertEqual(r["status"],"HOLD")
        r=demo("output-cap");self.assertEqual(r["capture"]["status"],"invalid");self.assertIsNone(r["capture"]["stdout"])
        r=demo("truncated-output");self.assertTrue(r["capture"]["stdout"]["truncated"]);self.assertFalse(r["evidence"]["current_completion"])
        r=demo("user-message-only");self.assertEqual([x["destination"] for x in r["protocol"]["routes"]],["user_warning"])
        r=demo("exit2-feedback");self.assertEqual(r["protocol"]["routes"][0]["destination"],"model_feedback")
        self.assert_no_authority(r)

    def test_timeout_async_duplicate_missing_stale_and_foreign(self):
        r=demo("timeout");self.assertEqual(r["capture"]["process_state"],"timeout");self.assertEqual(r["capture"]["duration_ms"],1000)
        self.assertFalse(r["evidence"]["current_completion"]);self.assertFalse(r["evidence"]["ran"])
        r=demo("async-pending");self.assertTrue(r["evidence"]["pending"]);self.assertEqual(r["status"],"PENDING")
        r=demo("async-late");self.assertTrue(r["evidence"]["late"]);self.assertTrue(r["evidence"]["session_closed"])
        self.assertFalse(r["evidence"]["current_completion"]);self.assertEqual(r["status"],"HOLD")
        for s in ("duplicate-event","missing-event","stale-event","foreign-capture"):
            r=demo(s);self.assertFalse(r["evidence"]["current_completion"]);self.assertEqual(r["status"],"HOLD")
            self.assertTrue(r["evidence"]["registered"])
        r=demo("foreign-capture");self.assertEqual(r["capture"]["status"],"binding_mismatch");self.assertIsNone(r["capture"]["stdout"])
        self.assertEqual(r["reason"],"capture_binding_mismatch")

    def test_distinct_receipt_current_slot_and_stale(self):
        for s,reason in (("foreign-receipt","receipt_binding_mismatch"),("stale-receipt","receipt_stale"),("missing-receipt","host_receipt_missing")):
            r=demo(s);self.assertEqual(r["reason"],reason);self.assertEqual(r["evidence"]["observed_route_count"],0)
            self.assertIsNone(r["evidence"]["receipt_alias"]);self.assertTrue(r["evidence"]["current_completion"])
        d,c,b=fixture_bundle("observed-synthetic");w=json.loads(b)
        for k,v in (("signal_sha256","0"*64),("witness_seq",3),("observed_ms",1151),("receipt_id",d["binding"]["invocation_id"])):
            a=copy.deepcopy(d);z=dict(w);z[k]=v;raw=canonical_json(z);a["host_receipt_sha256"]=sha(raw)
            r=diagnose(a,c,raw,alias_key=KEY)
            self.assertEqual(r["status"],"HOLD");self.assertEqual(r["evidence"]["observed_route_count"],0)

    def test_malformed_receipt_repin_is_not_selected_truth(self):
        d,c,b=fixture_bundle("observed-synthetic")
        for b2 in (b'{"simulated":true,"simulated":true}',b'{"receipt_id":123}',b'{"observed_ms":1e999}'):
            a=copy.deepcopy(d);a["host_receipt_sha256"]=sha(b2)
            r=diagnose(a,c,b2,alias_key=KEY)
            self.assertEqual(r["status"],"HOLD")
            self.assertEqual(r["evidence"]["observed_route_count"],0)

    def test_documented_narrow_exit2_whitespace_matches_evidence(self):
        d,c,_=fixture_bundle("exit2-feedback")
        obj=json.loads(c);whitespace=b" \t\r\n"
        obj["stdout"]={"data_b64":base64.b64encode(whitespace).decode("ascii"),"observed_bytes":len(whitespace),
                       "total_bytes":len(whitespace),"truncated":False}
        c=canonical_json(obj);d["capture_sha256"]=sha(c)
        d["events"][-1]["capture_sha256"]=sha(c);d["lifecycle_sha256"]=lifecycle_sha(d)
        r=diagnose(d,c,None,alias_key=KEY)
        self.assertEqual(r["status"],"PREDICTED_ONLY")
        self.assertEqual(r["protocol"]["routes"][0]["destination"],"model_feedback")
        d["events"].append({"binding":dict(d["binding"]),"sequence":4,"observed_at_ms":1150,
                            "kind":"host_observation_slot","capture_sha256":None})
        d["lifecycle_sha256"]=lifecycle_sha(d)
        # Separately known synthetic warning literal; not generated by policy.
        witness=canonical_json({"schema":"hook-signal.host-receipt.v1","simulated":True,"source_kind":"synthetic_host_observer",
            "receipt_id":"fixture-observer-exit2-whitespace","binding":dict(d["binding"]),"capture_sha256":sha(c),
            "lifecycle_sha256":d["lifecycle_sha256"],"signal_sha256":sha(WARNING),
            "route":{"source":"stderr_exit2","destination":"model_feedback","bytes":len(WARNING),"chars":len(WARNING),"utf16_units":len(WARNING)},
            "observation":"signal_observed","witness_seq":4,"observed_ms":1150})
        d["host_receipt_sha256"]=sha(witness)
        r=diagnose(d,c,witness,alias_key=KEY)
        self.assertEqual(r["status"],"OBSERVED_SYNTHETIC");self.assert_no_authority(r)

    def test_internal_observation_and_projection_spoof_rejected(self):
        original=evidence.EvidenceLedger.record_host_receipt
        def wrong_receipt(*a,**kw):
            r=original(*a,**kw)
            return replace(r,receipt_sha256="1"*64)
        with patch.object(evidence.EvidenceLedger,"record_host_receipt",wrong_receipt):
            with self.assertRaisesRegex(IntegrationError,"receipt_record_identity_mismatch"):demo("observed-synthetic")
        inspect=evidence.EvidenceLedger.inspect
        def wrong_time(*a,**kw):
            r=inspect(*a,**kw);return replace(r,inspected_ms=float(r.inspected_ms))
        with patch.object(evidence.EvidenceLedger,"inspect",wrong_time):
            with self.assertRaisesRegex(IntegrationError,"evidence_result_identity_mismatch"):demo("observed-synthetic")
        project=evidence.EvidenceLedger.public_report
        def wrong_count(*a,**kw):
            r=project(*a,**kw);r["observed_route_count"]=True;return r
        with patch.object(evidence.EvidenceLedger,"public_report",wrong_count):
            with self.assertRaisesRegex(IntegrationError,"public_evidence_projection_mismatch"):demo("observed-synthetic")
        predict=policy.predict_signal
        def wrong_signal(*a,**kw):
            r=predict(*a,**kw);return replace(r,routes=(replace(r.routes[0],sha256="0"*64),))
        with patch.object(policy,"predict_signal",wrong_signal):
            with self.assertRaisesRegex(IntegrationError,"protocol_signal_identity_mismatch"):demo("observed-synthetic")

    def test_no_undeclared_host_slot_and_no_missing_modeled_route(self):
        # Original exact, independently pinned receiver receipt but remove
        # the declared host slot. Re-pin lifecycle to the selected inventory.
        d,c,r=fixture_bundle("observed-synthetic")
        d["events"].pop();d["lifecycle_sha256"]=lifecycle_sha(d)
        w=json.loads(r);w["lifecycle_sha256"]=d["lifecycle_sha256"];r=canonical_json(w)
        d["host_receipt_sha256"]=sha(r)
        normal=diagnose(d,c,r,alias_key=KEY)
        self.assertEqual(normal["status"],"PREDICTED_ONLY");self.assertEqual(normal["evidence"]["observed_route_count"],0)
        orig=lifecycle.inspect
        def forged_slot(*a,**kw):
            x=orig(*a,**kw)
            return replace(x,host_slot_sequence=4,host_slot_observed_ms=1150) if x.current_completion and x.host_slot_sequence is None else x
        with patch.object(lifecycle,"inspect",forged_slot):
            with self.assertRaisesRegex(IntegrationError,"lifecycle_observation_inventory_mismatch"):
                diagnose(d,c,r,alias_key=KEY)
        # Both distinct modeled destinations use the same known invented text;
        # one observed route must never make the second silently disappear.
        d,c,r=fixture_bundle("observed-synthetic");obj=json.loads(c)
        content=canonical_json({"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":SIGNAL.decode("ascii")},
                                "systemMessage":SIGNAL.decode("ascii")})
        obj["stdout"]={"data_b64":base64.b64encode(content).decode("ascii"),"observed_bytes":len(content),
                       "total_bytes":len(content),"truncated":False}
        c=canonical_json(obj);d["capture_sha256"]=sha(c)
        d["events"][2]["capture_sha256"]=sha(c);d["lifecycle_sha256"]=lifecycle_sha(d)
        w=json.loads(r);w["capture_sha256"]=sha(c);w["lifecycle_sha256"]=d["lifecycle_sha256"];r=canonical_json(w)
        d["host_receipt_sha256"]=sha(r)
        report=diagnose(d,c,r,alias_key=KEY)
        self.assertEqual(report["evidence"]["predicted_route_count"],2)
        self.assertEqual(report["evidence"]["observed_route_count"],1)
        self.assertIs(report["evidence"]["all_predicted_routes_observed_fixture"],False)
        orig_predict=policy.predict_signal
        def omit(*a,**kw):
            q=orig_predict(*a,**kw)
            return replace(q,routes=q.routes[:1]) if len(q.routes)==2 else q
        with patch.object(policy,"predict_signal",omit):
            with self.assertRaisesRegex(IntegrationError,"protocol_route_inventory_mismatch"):
                diagnose(d,c,r,alias_key=KEY)

    def test_privacy_and_inert_content(self):
        d,c,r=fixture_bundle("inert-instruction")
        out=diagnose(d,c,r,alias_key=KEY);self.assertEqual(out["status"],"PREDICTED_ONLY")
        body=json.dumps(out)
        self.assertNotIn(INERT.decode("ascii"),body)
        self.assertNotIn("fixture-secret-marker",body)
        for k,v in d["binding"].items():
            if k.endswith("_sha256") or k.endswith("_id"):self.assertNotIn(v,body)
        for k in ("capture_sha256","lifecycle_sha256"):self.assertNotIn(d[k],body)
        self.assertNotIn(sha(INERT),body)
        self.assertNotIn("data_b64",body)
        other=diagnose(d,c,r,alias_key=b"x"*32)
        self.assertNotEqual(out["evidence"]["scope_alias"],other["evidence"]["scope_alias"])

    def test_manual_cli_exact_selected_files_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"original"
            rc,m=cli("fixture","--scenario","observed-synthetic","--output",str(f));self.assertEqual(rc,0)
            args=("verify","--selection",str(f/"selection.json"),"--selection-sha256",m["files"]["selection.json"]["sha256"],
                  "--capture",str(f/"capture.json"),"--host-receipt",str(f/"host-receipt.json"))
            rc,r=cli(*args);self.assertEqual(rc,0);self.assertEqual(r["status"],"OBSERVED_SYNTHETIC");self.assert_no_authority(r)
            for filename in ("selection.json","capture.json","host-receipt.json"):
                p=f/filename;raw=p.read_bytes();p.write_bytes(raw+b" ")
                rc,held=cli(*args);self.assertEqual(rc,2);self.assertEqual(held["status"],"HOLD");self.assertNotIn(d,json.dumps(held))
                p.write_bytes(raw)
            rc,r=cli("demo","--scenario","stderr-exit0");self.assertEqual(rc,0);self.assertEqual(r["status"],"NOT_ROUTED")
            rc,r=cli("demo","--scenario","async-late");self.assertEqual(rc,0);self.assertEqual(r["status"],"HOLD")

if __name__=="__main__":unittest.main()
