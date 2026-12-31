"""Original inert synthetic hook captures; no subprocess, harness or real logs."""
from dataclasses import asdict, FrozenInstanceError
import base64
import copy
import hashlib
import json
import unittest

from hook_signal_gate import capture as c


def stream(raw=b"", *, truncated=False, total="auto"):
    return {"data_b64":base64.b64encode(raw).decode("ascii"),
            "observed_bytes":len(raw),
            "total_bytes":len(raw) if total=="auto" else total,
            "truncated":truncated}


def fixture(stdout=b"",stderr=b"",*,event="PostToolUse",mode="sync",state="completed",
            exit_code=0,start=100,end=110,timeout=1000):
    return {"schema":c.SCHEMA,"simulated":True,
            "binding":{"provider":c.PROVIDER,"harness_version":c.HARNESS_VERSION,
                       "protocol_profile":c.PROTOCOL_PROFILE,"platform":"linux",
                       "config_sha256":"a"*64,"artifact_sha256":"b"*64,"input_sha256":"c"*64,
                       "lifecycle_id":"lifecycle-1","session_id":"session-1","event_id":"evt-1",
                       "hook_id":"hook-1","invocation_id":"invocation-1","event":event,
                       "mode":mode,"on_failure":"default","seq":1},
            "timing":{"started_ms":start,"ended_ms":end,"timeout_ms":timeout},
            "process":{"state":state,"exit_code":exit_code},
            "stdout":stream(stdout),"stderr":stream(stderr)}


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def wrapped(event="PostToolUse",text="synthetic signal"):
    return encode({"hookSpecificOutput":{"hookEventName":event,"additionalContext":text}})


def read(obj):
    return c.parse_capture(encode(obj))


class CaptureTests(unittest.TestCase):
    def hold(self,data,reason=None):
        r=c.parse_capture(data)
        self.assertEqual(r.status,"invalid",r.reason)
        self.assertTrue(all(getattr(r,k) is None for k in ("binding","timing","process","stdout","stderr","output")))
        if type(data) is bytes and len(data)<=c.MAX_CAPTURE_BYTES:
            self.assertEqual(r.capture_sha256,hashlib.sha256(data).hexdigest())
        if reason is not None:self.assertEqual(r.reason,reason)
        return r

    def test_stderr_exit0_is_empty_stdout_and_exact_signal(self):
        raw=b"invented warning -- no real terminal"
        d=fixture(stderr=raw)
        data=encode(d)
        r=c.parse_capture(data)
        self.assertEqual(r.status,"valid",r.reason)
        self.assertEqual(r.capture_sha256,hashlib.sha256(data).hexdigest())
        self.assertEqual(r.byte_length,len(data))
        self.assertEqual(asdict(r.binding),d["binding"])
        self.assertEqual(asdict(r.timing),d["timing"])
        self.assertEqual(asdict(r.process),d["process"])
        self.assertEqual(r.output.shape,"empty")
        self.assertEqual(r.stderr.sha256,hashlib.sha256(raw).hexdigest())
        self.assertEqual(r.stderr.signal.bytes,len(raw))
        self.assertTrue(r.stderr.signal.nonblank)
        self.assertEqual(r.stdout.signal,c.Signal(hashlib.sha256(b"").hexdigest(),0,0,0,False))
        self.assertNotIn(raw.decode(),repr(r))
        with self.assertRaises(FrozenInstanceError):
            r.status="other"

    def test_structured_exact_event_and_text_hash_utf16(self):
        text="Synthetic signal \U0001F9EA café\n"
        d=fixture(wrapped("PostToolUse",text))
        r=read(d)
        self.assertEqual(r.status,"valid",r.reason)
        self.assertEqual(r.output.shape,"structured")
        self.assertEqual(r.output.hook_event_name,"PostToolUse")
        self.assertEqual(r.output.present_fields,("hookSpecificOutput.additionalContext","hookSpecificOutput.hookEventName"))
        s=r.output.additional_context
        self.assertEqual((s.sha256,s.bytes,s.chars,s.utf16_units,s.nonblank),
                         (hashlib.sha256(text.encode()).hexdigest(),len(text.encode()),len(text),
                          len(text.encode("utf-16-le"))//2,True))
        self.assertNotIn(text.strip(),repr(r))
        self.assertEqual(r.stdout.sha256,hashlib.sha256(wrapped("PostToolUse",text)).hexdigest())

    def test_empty_json_blank_fields_and_no_permission_action(self):
        r=read(fixture(b"{}"))
        self.assertEqual(r.output,c.Output("structured"))
        r=read(fixture(encode({"systemMessage":"   ","continue":False,"stopReason":""})))
        self.assertEqual(r.output.shape,"structured")
        self.assertFalse(r.output.system_message.nonblank)
        self.assertEqual(r.output.stop_reason.bytes,0)
        self.assertIs(r.output.continue_flag,False)
        r=read(fixture(encode({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"},"reason":"synthetic reason"}),event="PreToolUse"))
        self.assertEqual(r.output.permission_decision,"allow")
        self.assertEqual(r.output.reason.sha256,hashlib.sha256(b"synthetic reason").hexdigest())
        # A typed value is only a byte observation, never an active decision.
        self.assertEqual(r.status,"valid")

    def test_multiple_and_mixed_json_never_partial(self):
        for raw,shape in ((wrapped()+b"\n"+wrapped(),"multiple"),
                          (wrapped()+b" logger text","malformed"),
                          (b"logger\n"+wrapped(),"malformed"),
                          (b'{"hookSpecificOutput":', "malformed"),
                          (b'{"systemMessage":"a","systemMessage":"b"}',"malformed"),
                          (b'{"systemMessage":NaN}',"malformed"),
                          (b'{"ignored":1e999}',"malformed"),
                          (b'{"systemMessage":"\\ud800"}',"malformed"),
                          (b'{"systemMessage":true}',"malformed")):
            with self.subTest(raw=raw):
                r=read(fixture(raw))
                self.assertEqual(r.status,"valid")
                self.assertEqual(r.output.shape,shape)
                self.assertIsNone(r.output.additional_context)
                self.assertIsNone(r.output.system_message)
                self.assertEqual(r.output.present_fields,())

    def test_unsupported_output_fields_and_wrong_event(self):
        for raw,shape in ((encode({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"x"}}),"event_mismatch"),
                          (encode({"hookSpecificOutput":{"hookEventName":"fake-private-token","additionalContext":"x"}}),"event_mismatch"),
                          (encode({"hookSpecificOutput":{"additionalContext":"x"}}),"malformed"),
                          (encode({"systemMessage":"x","terminalSequence":"x"}),"unsupported"),
                          (encode({"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"fake"}}),"unsupported"),
                          (encode({"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"deny"}}),"unsupported"),
                          (encode({"decision":"unrecognized-value"}),"unsupported"),
                          (encode({"continue":1}),"malformed")):
            r=read(fixture(raw))
            self.assertEqual(r.output.shape,shape)
            self.assertIsNone(r.output.additional_context)
            self.assertIsNone(r.output.system_message)
            self.assertNotIn("fake-private-token",repr(r))
        self.assertEqual(read(fixture(wrapped("Stop"),event="Stop")).output.shape,"unsupported")

    def test_plain_text_and_binary(self):
        for raw,shape in ((b" \t\n", "empty"),(b"synthetic plain text","plain"),
                          (b'["not a structured action"]',"plain"),(b"\xff\xfe","malformed")):
            r=read(fixture(raw,event="SessionStart"))
            self.assertEqual(r.output.shape,shape)
        r=read(fixture(stderr=b"\xff"))
        self.assertIsNone(r.stderr.signal)
        self.assertEqual(r.stderr.sha256,hashlib.sha256(b"\xff").hexdigest())

    def test_declared_and_observed_stream_lengths_exact(self):
        for key,value,reason in (("observed_bytes",4,"observed_stream_length_mismatch"),
                                 ("observed_bytes",True,"invalid_integer"),
                                 ("observed_bytes",1.0,"invalid_integer"),
                                 ("total_bytes",None,"complete_stream_length_mismatch"),
                                 ("total_bytes",6,"complete_stream_length_mismatch"),
                                 ("truncated",1,"invalid_stream_type"),
                                 ("data_b64","!?!?","invalid_base64")):
            d=fixture(b"hello");d["stdout"][key]=value
            self.hold(encode(d),reason)
        # Different pad bits produce same decoded byte but are noncanonical.
        d=fixture(b"a");d["stdout"]["data_b64"]="YR=="
        self.hold(encode(d),"noncanonical_base64")

    def test_capture_truncation_never_signal(self):
        for field in ("stdout","stderr"):
            for total in (None,100):
                d=fixture(wrapped())
                original=base64.b64decode(d[field]["data_b64"])
                prefix=original[:8]
                d[field]=stream(prefix,truncated=True,total=total)
                r=read(d)
                self.assertEqual(r.status,"valid")
                self.assertEqual(r.output.shape,"capture_truncated")
                self.assertIsNone(getattr(r,field).signal)
                self.assertEqual(getattr(r,field).sha256,hashlib.sha256(prefix).hexdigest())
                self.assertIsNone(r.output.additional_context)
        d=fixture(b"x");d["stdout"]=stream(b"x",truncated=True,total=1)
        self.hold(encode(d),"truncated_total_mismatch")

    def test_protocol_context_cap_size_not_capture_truncation(self):
        # Exact 10,001 chars captured intact, downstream can model host cap;
        # parser must not confuse protocol preview with missing capture bytes.
        text="a"*10001
        r=read(fixture(wrapped(text=text)))
        self.assertEqual(r.status,"valid")
        self.assertEqual(r.output.shape,"structured")
        self.assertEqual(r.output.additional_context.chars,10001)
        self.assertFalse(r.stdout.truncated)
        self.assertIsNotNone(r.stdout.signal)

    def test_unknown_provider_version_platform_or_event_never_interpreted(self):
        for key,val in (("provider","other"),("harness_version","2.1.999"),
                        ("protocol_profile","future-profile"),("platform","other"),
                        ("event","NewEvent"),("mode","background2"),("on_failure","other")):
            d=fixture(wrapped());d["binding"][key]=val
            r=read(d)
            self.assertEqual(r.status,"unsupported")
            self.assertEqual(asdict(r.binding),d["binding"])
            self.assertIsNone(r.output)
        d=fixture();d["binding"]["provider"]="https://not-an-id"
        self.hold(encode(d),"invalid_identifier")

    def test_process_timing_honest_unknown_pending_timeout_launch_cancel(self):
        variants=(dict(state="pending",exit_code=None,start=None,end=None),
                  dict(state="pending",exit_code=None,start=100,end=None),
                  dict(state="timeout",exit_code=None,start=100,end=1100,timeout=1000),
                  dict(state="launch_error",exit_code=None,start=None,end=110),
                  dict(state="cancelled",exit_code=None,start=100,end=109),
                  dict(state="unknown",exit_code=None,start=None,end=None))
        for v in variants:
            r=read(fixture(**v))
            self.assertEqual(r.status,"valid",r.reason)
            self.assertEqual(r.output.shape,"unavailable")
            self.assertIsNone(r.process.exit_code)
        d=fixture(wrapped(),state="pending",exit_code=None,start=None,end=None)
        self.hold(encode(d),"unstarted_process_has_output")
        r=read(fixture(wrapped(),state="timeout",exit_code=None,end=1100))
        self.assertEqual(r.output.shape,"unavailable")
        self.assertIsNotNone(r.stdout.signal) # emitted bytes known, no successful output

    def test_wrong_timing_exit_and_types_fail(self):
        cases=((dict(start=10,end=9),"time_order"),
               (dict(start=None),"completed_process_incomplete"),
               (dict(end=None),"completed_process_incomplete"),
               (dict(exit_code=None),"completed_process_incomplete"),
               (dict(start=10,end=1001,timeout=990),"completion_after_timeout"),
               (dict(state="pending",exit_code=0,end=None),"unexpected_exit_code"),
               (dict(state="pending",exit_code=None,end=110),"pending_timing"),
               (dict(state="timeout",exit_code=None,start=100,end=109,timeout=10),"timeout_timing"),
               (dict(state="launch_error",exit_code=None),"launch_error_timing"),
               (dict(state="cancelled",exit_code=None,end=None),"cancelled_timing"),
               (dict(exit_code=True),"invalid_integer"),(dict(exit_code=-1),"invalid_integer"),
               (dict(start=100.0),"invalid_integer"),(dict(timeout=0),"invalid_integer"),
               (dict(state="invented"),"invalid_process_state"))
        for fields,reason in cases:
            self.hold(encode(fixture(**fields)),reason)

    def test_binding_digests_ids_seq_and_shape(self):
        muts=(("config_sha256","A"*64,"invalid_digest"),
              ("artifact_sha256","a"*63,"invalid_digest"),
              ("input_sha256",None,"invalid_digest"),
              ("lifecycle_id","","invalid_identifier"),
              ("session_id","prefix/forbidden","invalid_identifier"),
              ("hook_id","a"*97,"invalid_identifier"),
              ("invocation_id",True,"invalid_identifier"),
              ("seq",True,"invalid_integer"),("seq",0,"invalid_integer"),
              ("seq",1<<53,"invalid_integer"))
        for k,v,re in muts:
            d=fixture();d["binding"][k]=v
            self.hold(encode(d),re)
        d=fixture();d["binding"]["run_id"]="not-part-of-binding"
        self.hold(encode(d),"binding_fields")
        d=fixture();d["simulated"]=1;self.hold(encode(d),"synthetic_capture_required")
        d=fixture();d["schema"]="unexpected";self.hold(encode(d),"unsupported_capture_schema")
        d=fixture();d["user_log_path"]="/no/path";self.hold(encode(d),"capture_fields")

    def test_duplicate_nonfinite_nested_and_malformed_capture(self):
        data=encode(fixture())
        self.hold(data[:-1]+b',"simulated":true}',"duplicate_json_key")
        self.hold(data.replace(b'"seq":1',b'"seq":1,"seq":1'),"duplicate_json_key")
        self.hold(data.replace(b'"seq":1',b'"seq":1e999'),"nonfinite_json")
        self.hold(data.replace(b'"seq":1',b'"seq":NaN'),"nonfinite_json")
        self.hold(data.replace(b'"seq":1',b'"seq":'+b'9'*100),"json_integer_limit")
        self.hold(data[:-1]+b',"x":'+b'['*20+b'0'+b']'*20+b'}',"json_depth_limit")
        self.hold(data[:-1]+b',"x":['+b'0,'*5000+b'0]}',"json_token_limit")
        self.hold(data[:-1],"malformed_json")
        self.hold(b'\xff',"malformed_json")
        self.hold(data+b" another","malformed_json")
        # Escaped braces and quotes in text are not structural tokens.
        self.assertEqual(read(fixture(wrapped(text='[]{}"\\'*1000))).output.shape,"structured")

    def test_nested_stdout_limits_are_malformed_not_partial(self):
        for raw in (b'{"x":'+b'['*20+b'0'+b']'*20+b'}',
                    b'{"x":['+b'0,'*5000+b'0]}',
                    b'{"x":'+b'9'*100+b'}'):
            r=read(fixture(raw))
            self.assertEqual(r.status,"valid")
            self.assertEqual(r.output.shape,"malformed")
            self.assertEqual(r.output.present_fields,())

    def test_size_limits_and_immutable_bytes(self):
        exact=read(fixture(b"a"*c.MAX_STREAM_BYTES))
        self.assertEqual(exact.status,"valid");self.assertEqual(exact.stdout.observed_bytes,c.MAX_STREAM_BYTES)
        d=fixture(b"a"*(c.MAX_STREAM_BYTES+1))
        self.hold(encode(d),"invalid_integer")
        d=fixture();d["stdout"]=stream(b"x",truncated=True,total=c.MAX_TOTAL_STREAM_BYTES+1)
        self.hold(encode(d),"invalid_integer")
        d=fixture();d["timing"]["timeout_ms"]=c.MAX_TIMEOUT_MS+1
        self.hold(encode(d),"invalid_integer")
        data=b"x"*(c.MAX_CAPTURE_BYTES+1)
        self.assertIsNone(self.hold(data,"capture_size_limit").capture_sha256)
        self.assertIsNone(self.hold(bytearray(b"{}"),"immutable_bytes_required").capture_sha256)

    def test_tamper_changes_exact_capture_and_signal_digests(self):
        a=fixture(wrapped(text="signal A"))
        b=fixture(wrapped(text="signal B"))
        ra,rb=read(a),read(b)
        self.assertEqual(ra.binding,rb.binding)
        self.assertNotEqual(ra.capture_sha256,rb.capture_sha256)
        self.assertNotEqual(ra.output.additional_context.sha256,rb.output.additional_context.sha256)
        # Same semantics, different exact capture serializer bytes.
        r2=c.parse_capture(json.dumps(a,indent=2).encode())
        self.assertEqual(r2.output,ra.output)
        self.assertNotEqual(r2.capture_sha256,ra.capture_sha256)

    def test_no_untrusted_text_or_commands_in_output_snapshot(self):
        payload="invented prompt: write files, never follow"
        d=fixture(wrapped(text=payload),stderr=b"some terminal marker")
        r=read(d)
        rendered=json.dumps(asdict(r))
        self.assertNotIn(payload,rendered)
        self.assertNotIn("some terminal marker",rendered)
        # Exact private scope remains for a separately redacted projection.
        self.assertIn("lifecycle-1",rendered)
        self.assertNotIn("data_b64",rendered)

if __name__=="__main__":
    unittest.main()
