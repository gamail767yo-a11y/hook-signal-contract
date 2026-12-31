"""Narrow, offline, documentation-modeled hook signal prediction.

Never executes a hook, changes a permission, prevents a tool call, interprets
a message as an instruction, or attests provider/model delivery. Input is
an explicitly selected synthetic capture and independently supplied pins.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import hmac
import json
import re

PROVIDER="claude_code"
HARNESS_VERSION="2.1.358"  # modeled fixture declaration; not a tested client
PROTOCOL_PROFILE="claude-code-hooks-docs-2026-12-31-subset-v1"
MAX_SIGNAL_BYTES=10_000
MAX_SIGNAL_UTF16=10_000
MAX_CAPTURE_BYTES=256*1024
MAX_STREAM_BYTES=64*1024
MAX_TIMEOUT_MS=3_600_000
MAX_INT=(1<<53)-1
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_BINDING={"provider","harness_version","protocol_profile","platform","config_sha256","artifact_sha256",
          "input_sha256","lifecycle_id","session_id","event_id","hook_id","invocation_id","event","mode","on_failure","seq"}
_CAPTURE_STATES=frozenset(("valid","invalid","unsupported","unknown"))
_PROCESS_STATES=frozenset(("completed","timeout","launch_error","unknown","pending","cancelled"))
_SHAPES=frozenset(("empty","plain","structured","malformed","multiple","event_mismatch","unsupported","capture_truncated","unavailable"))
_ALLOWED_FIELDS=frozenset(("hookSpecificOutput.hookEventName","hookSpecificOutput.additionalContext","systemMessage"))
_REASONS=frozenset(("invalid_expected_binding","invalid_expected_capture_sha256","capture_digest_mismatch",
                   "capture_parser_unavailable","capture_invalid","capture_unsupported","capture_unknown","binding_mismatch",
                   "profile_not_modeled","event_not_modeled","async_not_modeled","process_not_completed","timing_unknown",
                   "deadline_exceeded","capture_incomplete","output_unavailable","malformed_output","multiple_output",
                   "event_mismatch","unsupported_output","unsupported_control_fields","signal_limit_or_invalid",
                   "exit_not_modeled","mixed_exit2_output","no_modeled_signal","exit0_stderr_not_routed",
                   "exit0_plain_stdout_not_routed","exit2_no_nonblank_stderr","posttooluse_exit0_json_routes",
                   "posttooluse_exit2_feedback"))


class PolicyInputError(ValueError):
    """Closed generic input error, never echo raw capture fields."""


def _id(x):
    return type(x) is str and 1<=len(x)<=96 and _ID.fullmatch(x) is not None


def _sha(x):
    return type(x) is str and len(x)==64 and _SHA.fullmatch(x) is not None


def _int(x,lo=0,hi=MAX_INT):
    return type(x) is int and lo<=x<=hi


def _choice(x,choices):
    return type(x) is str and x in choices


def _binding(value):
    if (type(value) is not dict or len(value)!=len(_BINDING)
            or any(type(k) is not str for k in value) or value.keys()!=_BINDING):
        raise PolicyInputError("invalid_expected_binding")
    v=dict(value)
    # Permit syntactically bounded opaque unknown protocol labels to be
    # *bound* for an UNKNOWN observation; never grant them modeled semantics.
    if (any(not _id(v[n]) for n in ("provider","harness_version","protocol_profile","platform",
                    "lifecycle_id","session_id","event_id","hook_id","invocation_id","event","mode","on_failure"))
            or any(not _sha(v[n]) for n in ("config_sha256","artifact_sha256","input_sha256"))
            or not _int(v["seq"],1)):
        raise PolicyInputError("invalid_expected_binding")
    return v


def binding_fingerprint(expected_binding):
    """Canonical exact JSON binding digest, a pin not an authentication proof."""
    b=_binding(expected_binding)
    return sha256(json.dumps(b,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")).hexdigest()


@dataclass(frozen=True,slots=True)
class ProspectiveSignal:
    source:str
    destination:str
    sha256:str
    bytes:int
    chars:int
    utf16_units:int

    @property
    def signal_sha256(self):
        return self.sha256


@dataclass(frozen=True,slots=True,repr=False)
class ProtocolResult:
    status:str
    reason:str
    capture_sha256:str|None=None
    binding_sha256:str|None=None
    binding:object|None=None    # private exact adapter Binding only
    timing:object|None=None     # private exact adapter Timing only
    capture_status:str|None=None
    process_state:str|None=None
    exit_code:int|None=None
    output_shape:str|None=None
    routes:tuple[ProspectiveSignal,...]=()
    simulated:bool=True
    actual_delivery:str="unknown"
    model_comprehension:str="unknown"
    action_authorized:bool=False
    enforcement_verified:bool=False
    source_authenticated:bool=False
    registration_observed:bool=False
    execution_observed:bool=False


def _result(reason,*,status="unknown",routes=(),base=None):
    if reason not in _REASONS:reason="capture_unknown"
    return ProtocolResult(status,reason,**({} if base is None else base),routes=routes)


def _deps():
    # Exact independently authored parser, no caller-supplied validator/status.
    from .capture import CaptureResult,Binding,Timing,Process,Stream,Signal,Output,parse_capture,MAX_CAPTURE_BYTES
    return CaptureResult,Binding,Timing,Process,Stream,Signal,Output,parse_capture,MAX_CAPTURE_BYTES


def _signal_meta(s,Signal):
    # Captured decoded UTF-8 metadata only. Full bytes/hash comparison to a
    # separately observed host receipt belongs to the evidence layer.
    return (type(s) is Signal and _sha(s.sha256) and _int(s.bytes) and _int(s.chars)
            and _int(s.utf16_units) and s.chars<=s.utf16_units<=2*s.chars
            and s.chars<=s.bytes<=4*s.chars and type(s.nonblank) is bool
            and (not s.nonblank or s.chars>0))


def _limited(s,Signal):
    return _signal_meta(s,Signal) and s.bytes<=MAX_SIGNAL_BYTES and s.utf16_units<=MAX_SIGNAL_UTF16


def _route(s,source,destination):
    return ProspectiveSignal(source,destination,s.sha256,s.bytes,s.chars,s.utf16_units)


def _stream_complete(stream,Stream,Signal):
    if (type(stream) is not Stream or type(stream.truncated) is not bool or stream.truncated
            or not _int(stream.observed_bytes,0,MAX_STREAM_BYTES) or not _int(stream.total_bytes,0,MAX_STREAM_BYTES)
            or stream.observed_bytes!=stream.total_bytes or not _sha(stream.sha256)):
        return False
    s=stream.signal
    return (s is None or (_signal_meta(s,Signal)
            and s.bytes==stream.observed_bytes and s.sha256==stream.sha256))


def _shape(output,Output):
    return type(output) is Output and _choice(output.shape,_SHAPES)


def _predict(capture_bytes,expected,expected_capture_sha256):
    base={}
    if not _sha(expected_capture_sha256):
        return _result("invalid_expected_capture_sha256")
    try:
        CaptureResult,Binding,Timing,Process,Stream,Signal,Output,parse_capture,max_bytes=_deps()
    except (ImportError,AttributeError,TypeError,ValueError):
        return _result("capture_parser_unavailable")
    if (type(capture_bytes) is not bytes or not _int(max_bytes,1,MAX_CAPTURE_BYTES)
            or not 1<=len(capture_bytes)<=max_bytes):
        return _result("capture_invalid")
    digest=sha256(capture_bytes).hexdigest()
    if not hmac.compare_digest(digest,expected_capture_sha256):
        return _result("capture_digest_mismatch")
    base["capture_sha256"]=digest
    try:
        captured=parse_capture(capture_bytes)
        if (type(captured) is not CaptureResult or captured.capture_sha256!=digest
                or not _int(captured.byte_length,1,max_bytes) or captured.byte_length!=len(capture_bytes)
                or not _choice(captured.status,_CAPTURE_STATES)):
            return _result("capture_unknown",base=base)
        base["capture_status"]=captured.status
        # An unsupported version can retain an exact parsed binding, but no
        # prospective signal even if caller supplied a matching unsupported pin.
        if type(captured.binding) is Binding:
            try: observed=_binding(asdict(captured.binding))
            except PolicyInputError:return _result("binding_mismatch",base=base)
            if observed!=expected:return _result("binding_mismatch",base=base)
            base["binding"]=captured.binding
            base["binding_sha256"]=binding_fingerprint(expected)
        elif captured.status=="valid":return _result("binding_mismatch",base=base)
        if captured.status!="valid":
            return _result({"invalid":"capture_invalid","unsupported":"capture_unsupported","unknown":"capture_unknown"}[captured.status],base=base)
        if (expected["provider"]!=PROVIDER or expected["harness_version"]!=HARNESS_VERSION
                or expected["protocol_profile"]!=PROTOCOL_PROFILE
                or expected["platform"] not in ("linux","macos","windows")
                or expected["on_failure"] not in ("continue","block","default")):
            return _result("profile_not_modeled",base=base)
        if type(captured.timing) is Timing:base["timing"]=captured.timing
        p=captured.process
        if type(p) is Process and _choice(p.state,_PROCESS_STATES):
            base["process_state"]=p.state
            if p.exit_code is not None and _int(p.exit_code,0,255):base["exit_code"]=p.exit_code
        output=captured.output
        if _shape(output,Output):base["output_shape"]=output.shape
        if expected["event"]!="PostToolUse":return _result("event_not_modeled",base=base)
        if expected["mode"]!="sync":return _result("async_not_modeled",base=base)
        if (type(p) is not Process or p.state!="completed" or not _int(p.exit_code,0,255)):
            return _result("process_not_completed",base=base)
        t=captured.timing
        if (type(t) is not Timing or not _int(t.started_ms) or not _int(t.ended_ms) or not _int(t.timeout_ms,1,MAX_TIMEOUT_MS)
                or t.ended_ms<t.started_ms):
            return _result("timing_unknown",base=base)
        if t.ended_ms-t.started_ms>t.timeout_ms:return _result("deadline_exceeded",base=base)
        if not _stream_complete(captured.stdout,Stream,Signal) or not _stream_complete(captured.stderr,Stream,Signal):
            return _result("capture_incomplete",base=base)
        return _classify_complete_streams(captured.stdout, captured.stderr, output, p.exit_code, Signal, Output, base)
    except Exception:
        # Parser/dependency failure never becomes a route claim, raw error
        # text never exposed. KeyboardInterrupt/SystemExit still propagate.
        return _result("capture_unknown",base={k:v for k,v in base.items() if k in ("capture_sha256","binding_sha256","binding","capture_status")})



def _classify_complete_streams(stdout, stderr, output, exit_code, Signal, Output, base):
    """Common informational route semantics; callers check own evidence scope.

    This deliberately returns a ProtocolResult containing only prospective
    routes and no provider receipt. Fixture caller validates exact bindings;
    the separately selected-input inspector never supplies a fake binding.
    """
    if not _shape(output,Output):return _result("output_unavailable",base=base)
    problem={"malformed":"malformed_output","multiple":"multiple_output","event_mismatch":"event_mismatch",
             "unsupported":"unsupported_output","capture_truncated":"capture_incomplete","unavailable":"output_unavailable"}
    if output.shape in problem:return _result(problem[output.shape],base=base)
    if stdout.signal is None or stderr.signal is None:
        return _result("signal_limit_or_invalid",base=base)
    if exit_code==2:
        # PostToolUse already ran. Narrow documented stderr feedback
        # scenario only; mixed nonzero JSON/control behavior not modeled.
        if output.shape!="empty" or stdout.signal is None or stdout.signal.nonblank:
            return _result("mixed_exit2_output",base=base)
        if stderr.signal is None or not _limited(stderr.signal,Signal):
            return _result("signal_limit_or_invalid",base=base)
        if not stderr.signal.nonblank:
            return _result("exit2_no_nonblank_stderr",status="not_routed",base=base)
        return _result("posttooluse_exit2_feedback",status="eligible_signal",base=base,
                       routes=(_route(stderr.signal,"stderr_exit2","model_feedback"),))
    if exit_code!=0:return _result("exit_not_modeled",base=base)
    # Exit 0 stderr has no modeled Claude context channel for this event.
    # Plain stdout isn't a PostToolUse context channel either.
    if output.shape in ("empty","plain"):
        if not _limited(stdout.signal,Signal):return _result("signal_limit_or_invalid",base=base)
        reason=("exit0_plain_stdout_not_routed" if output.shape=="plain"
                else "exit0_stderr_not_routed" if stderr.observed_bytes>0 else "no_modeled_signal")
        return _result(reason,status="not_routed",base=base)
    if output.shape!="structured":return _result("output_unavailable",base=base)
    present=output.present_fields
    if (type(present) is not tuple or len(present)>16
            or any(type(k) is not str for k in present) or len(set(present))!=len(present)):
        return _result("unsupported_output",base=base)
    fields_seen=frozenset(present)
    # Decision, permission, continue, stop/rewrite/classifier etc. are
    # deliberately outside this tiny informational-only protocol model.
    if not fields_seen<=_ALLOWED_FIELDS or any(getattr(output,k,None) is not None
        for k in ("decision","permission_decision","continue_flag","reason","stop_reason")):
        return _result("unsupported_control_fields",base=base)
    event_field="hookSpecificOutput.hookEventName"
    context_field="hookSpecificOutput.additionalContext"
    if ((event_field in fields_seen)!=(output.hook_event_name is not None)
            or output.hook_event_name is not None and output.hook_event_name!="PostToolUse"
            or (context_field in fields_seen)!=(output.additional_context is not None)
            or ("systemMessage" in fields_seen)!=(output.system_message is not None)
            or output.additional_context is not None and output.hook_event_name!="PostToolUse"):
        return _result("event_mismatch",base=base)
    if stdout.signal is None:return _result("signal_limit_or_invalid",base=base)
    routes=[]
    for s,source,destination in ((output.additional_context,"stdout_additional_context","model_context"),
                                 (output.system_message,"stdout_system_message","user_warning")):
        if s is None:continue
        if not _limited(s,Signal):return _result("signal_limit_or_invalid",base=base)
        if s.nonblank:routes.append(_route(s,source,destination))
    return (_result("posttooluse_exit0_json_routes",status="eligible_signal",base=base,routes=tuple(routes))
            if routes else _result("no_modeled_signal",status="not_routed",base=base))

def predict_signal(capture_bytes,*,expected_binding,expected_capture_sha256):
    """Reparse selected capture with exact independent pins; prospective only."""
    try:expected=_binding(expected_binding)
    except (PolicyInputError,KeyError,TypeError,ValueError):
        return _result("invalid_expected_binding")
    return _predict(capture_bytes,expected,expected_capture_sha256)
