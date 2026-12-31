"""Actual independently authored parser + closed, original synthetic fixtures."""
from copy import deepcopy
from dataclasses import asdict,replace
import base64
import json
import unittest
from unittest.mock import patch

try:
    from hook_signal_gate.capture import parse_capture,MAX_CAPTURE_BYTES
    from hook_signal_gate.fixtures import capture_for,binding_for,canonical_json,sha,context_output,SIGNAL,WARNING,USER_NOTE,INERT,SCENARIOS
    AVAILABLE=True
except ImportError:
    AVAILABLE=False

from hook_signal_gate.policy import predict_signal,binding_fingerprint,MAX_SIGNAL_BYTES


@unittest.skipUnless(AVAILABLE,"requires independent capture parser and synthetic fixtures")
class ActualPredictionTests(unittest.TestCase):
    def call(self,case):
        raw=capture_for(case); binding=binding_for(case)
        return predict_signal(raw,expected_binding=binding,expected_capture_sha256=sha(raw))

    def dynamic(self,*,stdout=b"",stderr=b"",event="PostToolUse",code=0,mode="sync",changes=None):
        d=json.loads(capture_for("stderr-exit0"))
        d["binding"].update(event=event,mode=mode)
        d["process"]["exit_code"]=code
        for key,data in (("stdout",stdout),("stderr",stderr)):
            d[key]={"data_b64":base64.b64encode(data).decode("ascii"),"observed_bytes":len(data),"total_bytes":len(data),"truncated":False}
        if changes:changes(d)
        raw=canonical_json(d)
        return raw,d["binding"]

    def evaluate_dynamic(self,**kwargs):
        raw,expected=self.dynamic(**kwargs)
        return predict_signal(raw,expected_binding=expected,expected_capture_sha256=sha(raw))

    def no_authority(self,r):
        self.assertIs(r.simulated,True)
        self.assertEqual(r.actual_delivery,"unknown")
        self.assertEqual(r.model_comprehension,"unknown")
        for key in ("action_authorized","enforcement_verified","source_authenticated","registration_observed","execution_observed"):
            self.assertIs(getattr(r,key),False)

    def test_exit0_stderr_warning_present_but_not_modeled_claude_route(self):
        r=self.call("stderr-exit0")
        self.assertEqual((r.status,r.reason),("not_routed","exit0_stderr_not_routed"))
        self.assertEqual(r.process_state,"completed");self.assertEqual(r.exit_code,0)
        self.assertEqual(r.routes,())
        self.assertEqual(r.binding_sha256,binding_fingerprint(binding_for("stderr-exit0")))
        self.assertEqual(r.capture_sha256,sha(capture_for("stderr-exit0")))
        self.no_authority(r)

    def test_exact_posttooluse_context_eligible_not_observed(self):
        r=self.call("modeled-context")
        self.assertEqual(r.status,"eligible_signal")
        self.assertEqual(r.reason,"posttooluse_exit0_json_routes")
        self.assertEqual(len(r.routes),1)
        x=r.routes[0]
        self.assertEqual((x.source,x.destination),("stdout_additional_context","model_context"))
        self.assertEqual(x.sha256,sha(SIGNAL));self.assertEqual(x.signal_sha256,x.sha256)
        self.assertEqual((x.bytes,x.chars,x.utf16_units),(len(SIGNAL),len(SIGNAL),len(SIGNAL)))
        self.assertEqual(asdict(r.binding),binding_for("modeled-context"))
        self.no_authority(r)
        observed_case=self.call("observed-synthetic")
        self.assertEqual(observed_case.routes,r.routes)
        self.no_authority(observed_case)  # receipt not evaluated by this module

    def test_user_warning_is_not_model_context_and_two_routes_distinct(self):
        r=self.call("user-message-only")
        self.assertEqual(r.status,"eligible_signal")
        self.assertEqual([(x.source,x.destination,x.sha256) for x in r.routes],
                         [("stdout_system_message","user_warning",sha(USER_NOTE))])
        payload={"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"ctx 🌙\nfinish"},
                 "systemMessage":"user\nnotice"}
        r=self.evaluate_dynamic(stdout=canonical_json(payload),stderr=WARNING)
        self.assertEqual(r.status,"eligible_signal")
        self.assertEqual([x.destination for x in r.routes],["model_context","user_warning"])
        msg=payload["hookSpecificOutput"]["additionalContext"]
        self.assertEqual(r.routes[0].sha256,sha(msg.encode("utf8")))
        self.assertEqual(r.routes[0].chars,len(msg))
        self.assertEqual(r.routes[0].utf16_units,len(msg.encode("utf-16-le"))//2)
        self.assertEqual(r.routes[1].sha256,sha(payload["systemMessage"].encode()))
        self.no_authority(r)

    def test_exit2_stderr_only_model_feedback_not_blocking_tool(self):
        r=self.call("exit2-feedback")
        self.assertEqual((r.status,r.reason),("eligible_signal","posttooluse_exit2_feedback"))
        self.assertEqual([(x.source,x.destination,x.sha256) for x in r.routes],
                         [("stderr_exit2","model_feedback",sha(WARNING))])
        self.no_authority(r)
        empty=self.evaluate_dynamic(stderr=b" \t\n",code=2)
        self.assertEqual((empty.status,empty.reason),("not_routed","exit2_no_nonblank_stderr"))
        for stdout in (b"setup log",context_output(),b"{}"):
            mixed=self.evaluate_dynamic(stdout=stdout,stderr=WARNING,code=2)
            self.assertEqual(mixed.status,"unknown")
            self.assertFalse(mixed.routes)
        binary=self.evaluate_dynamic(stderr=b"\xff",code=2)
        self.assertEqual(binary.status,"unknown")

    def test_plain_and_empty_posttooluse_not_modeled_routing(self):
        for payload in (b"",b"  \r\n",b"plain fixture result",b'["context"]',b"{}",
                        canonical_json({"hookSpecificOutput":{"hookEventName":"PostToolUse"}}),
                        context_output(b" \t")):
            with self.subTest(payload=payload):
                r=self.evaluate_dynamic(stdout=payload)
                self.assertEqual(r.status,"not_routed")
                self.assertFalse(r.routes)
                self.no_authority(r)

    def test_caps_binary_and_truncation_never_eligible(self):
        within=self.evaluate_dynamic(stdout=context_output(b"x"*MAX_SIGNAL_BYTES))
        self.assertEqual(within.status,"eligible_signal")
        self.assertEqual(within.routes[0].bytes,MAX_SIGNAL_BYTES)
        for stdout in (context_output(b"x"*(MAX_SIGNAL_BYTES+1)),context_output("🌙".encode()*2501),
                       b"x"*(MAX_SIGNAL_BYTES+1),b"\xff"):
            r=self.evaluate_dynamic(stdout=stdout)
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        for case in ("truncated-output","output-cap"):
            if case in SCENARIOS:
                r=self.call(case);self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        self.assertEqual(self.evaluate_dynamic(stdout=context_output(),stderr=b"\xff").status,"unknown")

    def test_wrong_event_version_and_non_posttooluse_semantics_unknown(self):
        for case in ("wrong-event","unknown-version"):
            r=self.call(case);self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        for event in ("SessionStart","PreToolUse","Stop","FutureEvent"):
            for payload in (b"plain stdout",context_output(event=event)):
                r=self.evaluate_dynamic(stdout=payload,event=event)
                self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        for field,value in (("protocol_profile","future-profile"),("provider","future-provider"),("platform","future-platform")):
            r=self.evaluate_dynamic(stdout=context_output(),changes=lambda d,f=field,v=value:d["binding"].update({f:v}))
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)

    def test_async_timeout_launch_error_nonzero_unmodeled_and_late_unknown(self):
        for case in ("timeout","async-pending","async-late","registered-only","launch-error"):
            r=self.call(case)
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes);self.no_authority(r)
        registered=self.call("registered-only")
        self.assertEqual((registered.capture_status,registered.process_state),("valid","pending"))
        self.assertIsNone(registered.timing.started_ms)
        self.assertFalse(registered.registration_observed)
        for code in (1,3,126,255):
            r=self.evaluate_dynamic(stdout=context_output(),stderr=WARNING,code=code)
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        r=self.evaluate_dynamic(stdout=context_output(),changes=lambda d:d["timing"].update(ended_ms=d["timing"]["started_ms"]+d["timing"]["timeout_ms"]+1))
        self.assertEqual(r.status,"unknown")

    def test_malformed_multiple_nonfinite_duplicate_keys_and_controls_unknown(self):
        for case in ("malformed-json","multiple-json","nonfinite-json","unsupported-control"):
            r=self.call(case);self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        for data in (b'{"systemMessage":"a","systemMessage":"b"}',
                     b'{"systemMessage":1}',b'{"systemMessage":"ok","continue":false}',
                     b'{"systemMessage":"ok","decision":"block","reason":"info"}',
                     b'{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"allow"}}',
                     b'{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"ok","updatedToolOutput":{}}}',
                     b'{"hookSpecificOutput":{"additionalContext":"ok"}}'):
            r=self.evaluate_dynamic(stdout=data)
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes);self.no_authority(r)

    def test_capture_digest_and_exact_all_binding_fields_no_forged_relevance(self):
        raw=capture_for("modeled-context");expected=binding_for("modeled-context")
        self.assertEqual(predict_signal(raw+b"x",expected_binding=expected,expected_capture_sha256=sha(raw)).reason,"capture_digest_mismatch")
        self.assertEqual(self.call("foreign-capture").reason,"binding_mismatch")
        for field in ("config_sha256","artifact_sha256","input_sha256","lifecycle_id","session_id","event_id","hook_id","invocation_id","seq","platform","event","mode","on_failure"):
            other=deepcopy(expected)
            other[field]="f"*64 if field.endswith("_sha256") else (
                2 if field=="seq" else "windows" if field=="platform" else "SessionStart" if field=="event"
                else "async" if field=="mode" else "block" if field=="on_failure" else "other")
            r=predict_signal(raw,expected_binding=other,expected_capture_sha256=sha(raw))
            self.assertEqual(r.status,"unknown",field);self.assertEqual(r.reason,"binding_mismatch",field)
        huge=b"x"*(MAX_CAPTURE_BYTES+1)
        r=predict_signal(huge,expected_binding=expected,expected_capture_sha256=sha(huge))
        self.assertEqual(r.status,"unknown");self.assertFalse(r.routes);self.assertIsNone(r.capture_sha256)

    def test_inert_instruction_text_digest_only_no_execute_or_model_comprehension(self):
        r=self.call("inert-instruction")
        self.assertEqual(r.status,"eligible_signal")
        self.assertEqual(r.routes[0].sha256,sha(INERT))
        self.assertNotIn(INERT.decode(),json.dumps(asdict(r)))
        self.assertNotIn("fixture-secret-marker",json.dumps(asdict(r)))
        self.no_authority(r)

    def test_tampered_parser_metadata_or_failure_never_predicts(self):
        raw=capture_for("modeled-context");expected=binding_for("modeled-context")
        good=parse_capture(raw)
        wrong=replace(good,capture_sha256="f"*64)
        for parsed in (wrong,replace(good,binding=None),replace(good,process=replace(good.process,exit_code=True)),
                       replace(good,stdout=replace(good.stdout,total_bytes=good.stdout.observed_bytes+1)),
                       replace(good,output=replace(good.output,present_fields=("systemMessage",))),
                       replace(good,output=replace(good.output,additional_context=replace(good.output.additional_context,sha256="raw_secret")))):
            with patch("hook_signal_gate.capture.parse_capture",return_value=parsed):
                r=predict_signal(raw,expected_binding=expected,expected_capture_sha256=sha(raw))
                self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
        with patch("hook_signal_gate.capture.parse_capture",side_effect=RuntimeError("raw private text")):
            r=predict_signal(raw,expected_binding=expected,expected_capture_sha256=sha(raw))
            self.assertEqual(r.status,"unknown");self.assertFalse(r.routes)
            self.assertNotIn("raw private text",r.reason)

if __name__=="__main__":unittest.main()
