"""Original inert synthetic captures and independently authored host receipts."""
from dataclasses import replace
from hashlib import sha256
import base64
import copy
import json
import threading
import unittest
from unittest.mock import patch

from hook_signal_gate.evidence import EvidenceInputError,EvidenceLedger,canonical_bytes,canonical_sha256
from hook_signal_gate.capture import parse_capture
from hook_signal_gate.policy import predict_signal

KEY=b'h'*32
TEXT="fixture-only-observation-α"
NOTE="fixture-only-user-warning"
RAW_SECRET="inert:/not-a-real-private-path/fixture-marker"
PROFILE="claude-code-hooks-docs-2026-12-31-subset-v1"


def wire(value):
    # Independent canonical fixture author, not the policy or evidence helper.
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode("ascii")


def digest(blob):return sha256(blob).hexdigest()


def binding(**changes):
    row={"provider":"claude_code","harness_version":"2.1.358","protocol_profile":PROFILE,"platform":"linux",
         "config_sha256":digest(b"invented-config"),"artifact_sha256":digest(b"invented-artifact"),"input_sha256":digest(b"invented-i"),
         "session_id":"synthetic-secret-session","event_id":"synthetic-secret-event","lifecycle_id":"synthetic-secret-lifecycle",
         "hook_id":"synthetic-secret-hook","invocation_id":"synthetic-secret-invocation","event":"PostToolUse",
         "mode":"sync","on_failure":"default","seq":1}
    row.update(changes);return row


def stdout_context(text=TEXT,*,event="PostToolUse",note=None):
    d={"hookSpecificOutput":{"hookEventName":event,"additionalContext":text}}
    if note is not None:d["systemMessage"]=note
    return wire(d)


def capture(b,*,stdout=None,stderr=b'',process='completed',exit_code=0,start=1000,end=1100,truncated=False):
    if stdout is None:stdout=stdout_context()
    def stream(data,trunc):
        return {"data_b64":base64.b64encode(data).decode('ascii'),"observed_bytes":len(data),
                "total_bytes":len(data)+100 if trunc else len(data),"truncated":trunc}
    return wire({"schema":"hook-signal.capture.v1","simulated":True,"binding":b,
                 "timing":{"started_ms":start,"ended_ms":end,"timeout_ms":1000},
                 "process":{"state":process,"exit_code":exit_code},"stdout":stream(stdout,truncated),"stderr":stream(stderr,False)})


def lifetime_digest(b,created,age,events):
    # Independent fixture declaration formula; full per-event binding checked
    # by the evidence/watchdog separately.
    return digest(wire({"schema":"hook-signal.lifecycle-inventory.v1","binding":b,"created_ms":created,"max_age_ms":age,
                        "limits":{"max_events":64,"max_capture_bytes":2097152,"max_span_ms":300000},
                        "events":[{k:e[k] for k in ("sequence","observed_at_ms","kind","capture_sha256")} for e in events]}))


def timeline(b,blob,*,slot=True,closed=False,kind='completed',event_time=1100):
    def event(sequence,kind,time,cap=None):
        return {"binding":dict(b),"sequence":sequence,"observed_at_ms":time,"kind":kind,"capture_sha256":cap}
    rows=[event(1,"registered",900),event(2,"started",1000),event(3,kind,event_time,digest(blob))]
    if slot:rows.append(event(4,"host_observation_slot",1150))
    if closed:rows.append(event(len(rows)+1,"session_closed",1175))
    return rows


def selection(*,b=None,blob=None,events=None,slot=True,closed=False,now=1200,lifetime_age=5000,receipt_age=200,**changes):
    b=binding() if b is None else b;blob=capture(b) if blob is None else blob
    events=timeline(b,blob,slot=slot,closed=closed) if events is None else events
    args=dict(expected_capture_sha256=digest(blob),expected_binding=b,lifecycle_events=events,lifecycle_created_ms=900,
              expected_lifecycle_sha256=lifetime_digest(b,900,lifetime_age,events),now_ms=now,max_lifecycle_age_ms=lifetime_age,
              max_receipt_age_ms=receipt_age)
    args.update(changes)
    return EvidenceLedger.from_selected(blob,**args),b,blob,events,args


def receipt(b,blob,events,*,text=TEXT,source="stdout_additional_context",destination="model_context",witness_seq=4,observed_ms=1150,
            lifetime_age=5000,**changes):
    data=text.encode("utf8")
    obj={"schema":"hook-signal.host-receipt.v1","simulated":True,"source_kind":"synthetic_host_observer",
         "receipt_id":"independent-synthetic-host-receipt","binding":dict(b),"capture_sha256":digest(blob),
         "lifecycle_sha256":lifetime_digest(b,900,lifetime_age,events),"signal_sha256":digest(data),
         "route":{"source":source,"destination":destination,"bytes":len(data),"chars":len(text),"utf16_units":len(text.encode("utf-16-le"))//2},
         "observation":"signal_observed","witness_seq":witness_seq,"observed_ms":observed_ms}
    obj.update(changes);return wire(obj)


def record(l,raw,now=1200):return l.record_host_receipt(raw,expected_receipt_sha256=digest(raw),now_ms=now)


class EvidenceTests(unittest.TestCase):
    def test_actual_prediction_then_distinct_selected_receipt(self):
        l,b,blob,events,args=selection()
        selected=l.inspect(now_ms=1200)
        self.assertEqual((selected.verdict,selected.reason,selected.predicted_route_count,selected.observed_route_count),
                         ("HOLD","host_receipt_missing",1,0))
        self.assertTrue(selected.registered and selected.started and selected.ran and selected.emitted and selected.current_completion)
        raw=receipt(b,blob,events)
        rr=record(l,raw);self.assertTrue(rr.accepted);self.assertEqual(rr.receipt_sha256,digest(raw))
        observed=l.inspect(now_ms=1200)
        self.assertEqual((observed.verdict,observed.receipt_status,observed.observed_route_count),("PASS","observed_fixture",1))
        self.assertTrue(observed.host_observed_fixture and observed.all_predicted_routes_observed_fixture)
        self.assertEqual((observed.observed_route.source,observed.observed_route.destination),("stdout_additional_context","model_context"))
        self.assertEqual(observed.observed_route.signal_sha256,digest(TEXT.encode()))
        self.assertEqual(observed.host_receipt.witness_seq,4);self.assertEqual(observed.host_receipt.observed_ms,1150)
        self.assertEqual(observed.actual_delivery,"unknown");self.assertEqual(observed.model_comprehension,"unknown")
        for flag in ("host_authenticated","source_authenticated","action_authorized","enforcement_verified","live_ready"):
            self.assertFalse(getattr(observed,flag))

    def test_no_slot_does_not_infer_delivery(self):
        l,b,blob,events,args=selection(slot=False)
        self.assertEqual(l.inspect(now_ms=1200).reason,"host_slot_missing")
        self.assertFalse(record(l,receipt(b,blob,events)).accepted)
        self.assertEqual(l.inspect(now_ms=1200).observed_route_count,0)

    def test_multi_route_one_exact_user_warning_not_model(self):
        b=binding();blob=capture(b,stdout=stdout_context(note=NOTE));l,_,_,events,_=selection(b=b,blob=blob)
        self.assertEqual(l.inspect(now_ms=1200).predicted_route_count,2)
        rr=record(l,receipt(b,blob,events,text=NOTE,source="stdout_system_message",destination="user_warning"))
        self.assertTrue(rr.accepted)
        out=l.inspect(now_ms=1200)
        self.assertEqual(out.observed_route.destination,"user_warning")
        self.assertFalse(out.all_predicted_routes_observed_fixture)
        self.assertEqual(out.model_comprehension,"unknown")

    def test_stderr_exit2_feedback_not_permission_enforcement(self):
        b=binding();blob=capture(b,stdout=b"",stderr=TEXT.encode("utf8"),exit_code=2)
        l,_,_,events,_=selection(b=b,blob=blob)
        rr=record(l,receipt(b,blob,events,text=TEXT,source="stderr_exit2",destination="model_feedback"))
        self.assertTrue(rr.accepted,rr.reason)
        out=l.inspect(now_ms=1200)
        self.assertEqual(out.observed_route.destination,"model_feedback");self.assertFalse(out.action_authorized)
        self.assertTrue(out.emitted);self.assertEqual(out.actual_delivery,"unknown")

    def test_stderr_exit2_whitespace_stdout_independent_receipt(self):
        # Exact complete UTF-8, whitespace-only stdout is the reviewed
        # policy's empty-output shape; not a nonempty structured/control path.
        b=binding();blob=capture(b,stdout=b" \t\r\n",stderr=TEXT.encode("utf8"),exit_code=2)
        parsed=parse_capture(blob)
        self.assertEqual(parsed.output.shape,"empty")
        self.assertGreater(parsed.stdout.observed_bytes,0)
        self.assertIs(parsed.stdout.signal.nonblank,False)
        l,_,_,events,_=selection(b=b,blob=blob)
        rr=record(l,receipt(b,blob,events,text=TEXT,source="stderr_exit2",destination="model_feedback"))
        self.assertTrue(rr.accepted,rr.reason)
        self.assertEqual(l.inspect(now_ms=1200).verdict,"PASS")
        # Nonblank, invalid UTF-8, truncated or mixed stdout is still ineligible.
        for raw,trunc in ((b"x",False),(b"\xff",False),(b" \t",True),(stdout_context(),False)):
            blob=capture(b,stdout=raw,stderr=TEXT.encode("utf8"),exit_code=2,truncated=trunc)
            l,_,_,events,_=selection(b=b,blob=blob,slot=False)
            self.assertEqual(l.inspect(now_ms=1200).verdict,"HOLD")
            self.assertFalse(record(l,receipt(b,blob,events,text=TEXT,source="stderr_exit2",destination="model_feedback")).accepted)

    def test_wrong_channel_lengths_content_and_foreign_binding(self):
        for patch_row in (
            {"signal_sha256":"1"*64},{"capture_sha256":"2"*64},{"lifecycle_sha256":"3"*64},
            {"binding":binding(session_id="other")},{"binding":binding(event_id="other")},
            {"binding":binding(lifecycle_id="other")},{"binding":binding(invocation_id="other")},
            {"binding":binding(seq=2)},{"binding":binding(config_sha256="4"*64)},
            {"binding":binding(artifact_sha256="5"*64)},{"binding":binding(input_sha256="6"*64)},
            {"route":{"source":"stdout_system_message","destination":"user_warning","bytes":3,"chars":3,"utf16_units":3}},
            {"route":{"source":"stdout_additional_context","destination":"model_context","bytes":4,"chars":4,"utf16_units":4}},
        ):
            l,b,blob,events,args=selection()
            rr=record(l,receipt(b,blob,events,**patch_row))
            self.assertFalse(rr.accepted,patch_row)
            out=l.inspect(now_ms=1200)
            self.assertEqual(out.verdict,"HOLD")
            self.assertEqual(out.observed_route_count,0)

    def test_host_pin_and_independent_record_shape(self):
        variants=(
            {"source_kind":"hook_stdout"},{"simulated":False},{"observation":"model_understood"},
            {"receipt_id":"synthetic-secret-invocation"},{"witness_seq":True},{"observed_ms":1150.0},
            {"route":{"source":"stdout_additional_context","destination":"user_warning","bytes":3,"chars":3,"utf16_units":3}},
        )
        for ch in variants:
            l,b,blob,events,args=selection()
            self.assertFalse(record(l,receipt(b,blob,events,**ch)).accepted)
            self.assertEqual(l.inspect(now_ms=1200).verdict,"HOLD")
        l,b,blob,events,args=selection();raw=receipt(b,blob,events)
        self.assertFalse(l.record_host_receipt(raw,expected_receipt_sha256=None,now_ms=1200).accepted)
        self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_pin_missing")
        l,b,blob,events,args=selection()
        self.assertFalse(l.record_host_receipt(raw,expected_receipt_sha256="0"*64,now_ms=1200).accepted)
        self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_pin_mismatch")
        l,b,blob,events,args=selection()
        self.assertFalse(l.record_host_receipt(blob,expected_receipt_sha256=digest(blob),now_ms=1200).accepted)
        self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_not_distinct")

    def test_exact_slot_required_before_closure(self):
        for ch in ({"witness_seq":3},{"witness_seq":5},{"observed_ms":1099},{"observed_ms":1151},{"observed_ms":1250}):
            l,b,blob,events,args=selection()
            rr=record(l,receipt(b,blob,events,**ch))
            self.assertFalse(rr.accepted);self.assertEqual(rr.reason,"receipt_slot_mismatch")
        l,b,blob,events,args=selection(closed=True)
        self.assertFalse(record(l,receipt(b,blob,events)).accepted)
        out=l.inspect(now_ms=1200)
        self.assertTrue(out.session_closed);self.assertFalse(out.current_completion)
        self.assertEqual(out.reason,"session_closed");self.assertEqual(out.observed_route_count,0)

    def test_stale_receipt_separate_from_current_lifecycle(self):
        l,b,blob,events,args=selection(now=1500,receipt_age=200)
        rr=record(l,receipt(b,blob,events),now=1500)
        self.assertFalse(rr.accepted);self.assertEqual(rr.reason,"receipt_stale")
        out=l.inspect(now_ms=1500)
        self.assertTrue(out.current_completion);self.assertEqual(out.verdict,"HOLD")
        l,b,blob,events,args=selection()
        self.assertTrue(record(l,receipt(b,blob,events)).accepted)
        self.assertEqual(l.inspect(now_ms=1350).verdict,"PASS")
        self.assertEqual(l.inspect(now_ms=1351).reason,"receipt_stale")
        self.assertIsNone(l.inspect(now_ms=1351).host_receipt)
        self.assertEqual(l.inspect(now_ms=10000).reason,"lifecycle_stale")
        self.assertFalse(l.inspect(now_ms=10000).current_completion)

    def test_replay_and_concurrency_hold(self):
        l,b,blob,events,args=selection();raw=receipt(b,blob,events)
        self.assertTrue(record(l,raw).accepted);self.assertEqual(l.inspect(now_ms=1200).verdict,"PASS")
        self.assertFalse(record(l,raw).accepted);self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_replayed")
        l,b,blob,events,args=selection();raw=receipt(b,blob,events)
        barrier=threading.Barrier(16);results=[]
        def attempt():
            barrier.wait();results.append(record(l,raw).accepted)
        threads=[threading.Thread(target=attempt) for _ in range(16)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(sum(results),1)
        self.assertEqual(l.inspect(now_ms=1200).verdict,"HOLD")

    def test_lifecycle_duplicate_gap_foreign_and_tamper(self):
        for kind in ("duplicate","gap","foreign","pin","time","capture"):
            b=binding();blob=capture(b);events=timeline(b,blob)
            if kind=="duplicate":events.insert(2,copy.deepcopy(events[1]))
            elif kind=="gap":events[2]["sequence"]=4
            elif kind=="foreign":events[2]["binding"]["session_id"]="other"
            elif kind=="time":events[3]["observed_at_ms"]=1050
            elif kind=="capture":events[2]["capture_sha256"]="9"*64
            extra={"expected_lifecycle_sha256":"0"*64} if kind=="pin" else {}
            l,_,_,_,_=selection(b=b,blob=blob,events=events,**extra)
            out=l.inspect(now_ms=1200)
            self.assertEqual(out.verdict,"HOLD",kind);self.assertFalse(out.current_completion,kind)
            self.assertFalse(record(l,receipt(b,blob,events)).accepted,kind)

    def test_unsupported_truncated_malformed_wrong_event_no_promotion(self):
        for name in ("unsupported","truncated","malformed","wrong-event","stderr-exit0","control"):
            b=binding(harness_version="999.0.0") if name=="unsupported" else binding()
            data=capture(b,stdout=stdout_context(),truncated=True) if name=="truncated" else capture(
                b,stdout=(b'{"broken":' if name=="malformed" else stdout_context(event="SessionStart") if name=="wrong-event"
                         else b"" if name=="stderr-exit0" else wire({"decision":"block","reason":"inert fixture"}) if name=="control"
                         else stdout_context()),stderr=b"warning" if name=="stderr-exit0" else b"")
            events=timeline(b,data,slot=False)
            l,_,_,_,_=selection(b=b,blob=data,events=events)
            out=l.inspect(now_ms=1200)
            self.assertEqual(out.verdict,"HOLD",name);self.assertEqual(out.observed_route_count,0,name)
            self.assertEqual(out.model_comprehension,"unknown")
            self.assertFalse(record(l,receipt(b,data,events)).accepted,name)

    def test_wrong_selected_capture_pin_or_binding(self):
        b=binding();blob=capture(b);l,_,_,_,_=selection(b=b,blob=blob,expected_capture_sha256="0"*64)
        self.assertEqual(l.inspect(now_ms=1200).reason,"capture_pin_mismatch")
        l,_,_,_,_=selection(b=b,blob=capture(binding(event_id="foreign")))
        out=l.inspect(now_ms=1200);self.assertEqual(out.reason,"capture_binding_mismatch")
        self.assertFalse(out.current_completion);self.assertEqual(out.observed_route_count,0)

    def test_policy_claim_wrong_route_or_version_cannot_promote(self):
        b=binding();blob=capture(b)
        good=predict_signal(blob,expected_binding=b,expected_capture_sha256=digest(blob))
        fabricated=replace(good,routes=(replace(good.routes[0],sha256="0"*64),))
        with patch("hook_signal_gate.policy.predict_signal",return_value=fabricated):
            l,_,_,_,_=selection(b=b,blob=blob)
            self.assertEqual(l.inspect(now_ms=1200).reason,"policy_invalid")
            self.assertEqual(l.inspect(now_ms=1200).predicted_route_count,0)
        fabricated=replace(good,actual_delivery="verified")
        with patch("hook_signal_gate.policy.predict_signal",return_value=fabricated):
            l,_,_,_,_=selection(b=b,blob=blob);self.assertEqual(l.inspect(now_ms=1200).verdict,"HOLD")

    def test_clock_regression_and_private_projection(self):
        b=binding();blob=capture(b,stdout=stdout_context(text=RAW_SECRET));l,_,_,events,_=selection(b=b,blob=blob)
        self.assertTrue(record(l,receipt(b,blob,events,text=RAW_SECRET)).accepted)
        out=l.public_report(now_ms=1200,alias_key=KEY);wire_view=wire(out).decode()
        self.assertEqual(out["verdict"],"PASS")
        for raw in (TEXT,RAW_SECRET,b["session_id"],b["event_id"],b["lifecycle_id"],b["hook_id"],b["invocation_id"],
                    b["config_sha256"],b["artifact_sha256"],b["input_sha256"],digest(blob),digest(RAW_SECRET.encode()),
                    "independent-synthetic-host-receipt","data_b64"):
            self.assertNotIn(raw,wire_view)
        self.assertIsInstance(out["receipt_alias"],str);self.assertEqual(out["actual_delivery"],"unknown")
        self.assertNotEqual(l.public_report(now_ms=1200,alias_key=b'g'*32)["scope_alias"],out["scope_alias"])
        held=l.inspect(now_ms=1199);self.assertEqual(held.reason,"clock_regression");self.assertFalse(held.current_completion)
        self.assertEqual(held.observed_route_count,0)
        with self.assertRaises(EvidenceInputError):l.public_report(now_ms=1200,alias_key=b"x")

    def test_valid_clock_rollback_retires_current_receipt_and_preserves_prior_fault(self):
        l,b,blob,events,_=selection()
        raw=receipt(b,blob,events)
        self.assertTrue(record(l,raw).accepted)
        self.assertEqual(l.inspect(now_ms=1200).verdict,"PASS")
        # Malformed read does not itself mutate chronology.
        self.assertEqual(l.inspect(now_ms=True).verdict,"HOLD")
        self.assertEqual(l.inspect(now_ms=1200).verdict,"PASS")
        self.assertEqual(l.inspect(now_ms=1199).reason,"clock_regression")
        for now in (1200,1201,1300):
            held=l.inspect(now_ms=now)
            self.assertEqual(held.reason,"clock_regression")
            self.assertEqual(held.verdict,"HOLD");self.assertFalse(held.current_completion)
            self.assertEqual(held.observed_route_count,0)
            self.assertFalse(record(l,raw,now=now).accepted)
        # An existing independent receipt fault is not erased by rollback.
        l,b,blob,events,_=selection()
        self.assertFalse(record(l,receipt(b,blob,events,signal_sha256="0"*64)).accepted)
        self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_route_mismatch")
        self.assertEqual(l.inspect(now_ms=1199).verdict,"HOLD")
        self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_route_mismatch")

    def test_strict_canonical_and_receipt_malformed_json(self):
        for bad in ({"x":True,"y":float("nan")},{"x":1.5},{1:"x"},{"x":object()},{"x":"a"*4097},{"x":10**100}):
            with self.assertRaises(EvidenceInputError):canonical_bytes(bad)
        self.assertNotEqual(canonical_sha256({"x":True}),canonical_sha256({"x":1}))
        for raw in (b'{"schema":"x","schema":"y"}',b'{"x":NaN}',b'{"x":1e999}',b'\xff',b'[]',b'{'*3000):
            l,_,_,_,_=selection()
            self.assertFalse(record(l,raw).accepted);self.assertEqual(l.inspect(now_ms=1200).reason,"receipt_invalid")

    def test_pinned_lifecycle_age_cannot_widen_existing_digest(self):
        b=binding();blob=capture(b);events=timeline(b,blob)
        l,_,_,_,_=selection(b=b,blob=blob,events=events,lifetime_age=6000,
                            expected_lifecycle_sha256=lifetime_digest(b,900,5000,events))
        self.assertEqual(l.inspect(now_ms=1200).reason,"lifecycle_pin_mismatch")
        with self.assertRaises(EvidenceInputError):selection(b=b,blob=blob,now=True)

if __name__=="__main__":unittest.main()
