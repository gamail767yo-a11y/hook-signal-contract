"""Exact selected capture and separate synthetic host observation receipts.

No actual hook execution, host authentication, model comprehension, model
delivery, enforcement, provider requests, user logs, or action authority.
A SHA pins exact selected synthetic bytes, not the truth or origin of them.
The trusted offline application supplies fixture clocks and predeclared pins.
"""
from __future__ import annotations
from dataclasses import asdict,dataclass,fields
from hashlib import sha256
import hmac
import json
import re
import threading

MAX_CAPTURE_BYTES=2*1024*1024
MAX_RECEIPT_BYTES=32*1024
MAX_EVENTS=64
MAX_AGE_MS=3_600_000
MAX_LIFECYCLE_AGE_MS=300_000
MAX_INT=(1<<53)-1
MAX_CANONICAL_BYTES=2*1024*1024
MAX_CANONICAL_NODES=32768
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_SHA=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
_BINDING_KEYS=frozenset(("provider","harness_version","protocol_profile","platform","config_sha256","artifact_sha256","input_sha256",
                        "lifecycle_id","session_id","event_id","hook_id","invocation_id","event","mode","on_failure","seq"))
_BINDING_IDS=_BINDING_KEYS-{"config_sha256","artifact_sha256","input_sha256","seq"}
_EVENT_KEYS=frozenset(("binding","sequence","observed_at_ms","kind","capture_sha256"))
_EVENT_KINDS=frozenset(("registered","started","pending","deferred","completed","timeout","cancelled","launch_error","unknown",
                        "session_closed","host_observation_slot"))
_RECEIPT_KEYS=frozenset(("schema","simulated","source_kind","receipt_id","binding","capture_sha256","lifecycle_sha256",
                         "signal_sha256","route","observation","witness_seq","observed_ms"))
_ROUTE_KEYS=frozenset(("source","destination","bytes","chars","utf16_units"))
_ROUTES={"stdout_additional_context":"model_context","stdout_system_message":"user_warning","stderr_exit2":"model_feedback"}
_POLICY_STATES=frozenset(("eligible_signal","not_routed","unknown"))
_CAPTURE_STATES=frozenset(("valid","invalid","unsupported","unknown"))
_POLICY_REASONS=frozenset(("invalid_expected_binding","invalid_expected_capture_sha256","capture_digest_mismatch",
    "capture_parser_unavailable","capture_invalid","capture_unsupported","capture_unknown","binding_mismatch","profile_not_modeled",
    "event_not_modeled","async_not_modeled","process_not_completed","timing_unknown","deadline_exceeded","capture_incomplete",
    "output_unavailable","malformed_output","multiple_output","event_mismatch","unsupported_output","unsupported_control_fields",
    "signal_limit_or_invalid","exit_not_modeled","mixed_exit2_output","no_modeled_signal","exit0_stderr_not_routed",
    "exit0_plain_stdout_not_routed","exit2_no_nonblank_stderr","posttooluse_exit0_json_routes","posttooluse_exit2_feedback"))
_REASON_TO_STATUS={
    "current_fixture_host_receipt":"observed_fixture",
    "host_receipt_missing":"missing","host_slot_missing":"missing",
    "capture_pin_mismatch":"foreign","capture_binding_mismatch":"foreign","lifecycle_pin_mismatch":"foreign",
    "lifecycle_binding_mismatch":"foreign","lifecycle_capture_mismatch":"foreign","receipt_binding_mismatch":"foreign",
    "receipt_route_mismatch":"foreign",
    "receipt_pin_missing":"invalid","receipt_pin_mismatch":"invalid","receipt_invalid":"invalid","receipt_not_distinct":"invalid",
    "receipt_replayed":"replayed","receipt_slot_mismatch":"late","session_closed":"late","late_lifecycle":"late",
    "receipt_stale":"stale","lifecycle_stale":"stale","clock_regression":"stale",
    "capture_ineligible":"ineligible","policy_not_eligible":"ineligible","lifecycle_incomplete":"ineligible",
    "capture_truncated":"ineligible","deferred_lifecycle":"ineligible",
    "lifecycle_invalid":"unknown","policy_invalid":"unknown","capture_invalid":"unknown",
}
_LIFECYCLE_FLAGS=("registered","started","ran","emitted","pending","deferred","late","truncated","session_closed","current_completion")


class EvidenceInputError(ValueError):
    """Fixed safe diagnostics, never selected content."""


def _id(x):return type(x) is str and _ID.fullmatch(x) is not None
def _sha(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _int(x,lo=0,hi=MAX_INT):return type(x) is int and lo<=x<=hi


def canonical_bytes(value):
    """Exact bounded canonical JSON, no type coercion or unbounded allocation."""
    remaining=MAX_CANONICAL_NODES
    budget=MAX_CANONICAL_BYTES
    def charge(n):
        nonlocal budget
        budget-=n
        if budget<0:raise EvidenceInputError("canonical_limit")
    def walk(v,depth=0):
        nonlocal remaining
        remaining-=1;charge(2)
        if remaining<0 or depth>24:raise EvidenceInputError("canonical_limit")
        t=type(v)
        if v is None or t is bool:charge(5);return v
        if t is int:
            if not -MAX_INT<=v<=MAX_INT:raise EvidenceInputError("canonical_integer_limit")
            charge(18);return v
        if t is float:
            # Hook timing, sequence, digests and counts are all exact integers;
            # no float is part of this evidence JSON contract.
            raise EvidenceInputError("canonical_noninteger_number")
        if t is str:
            if len(v)>4096:raise EvidenceInputError("canonical_string_limit")
            charge(len(v)*12+2);return v
        if t is dict:
            if len(v)>MAX_CANONICAL_NODES:raise EvidenceInputError("canonical_limit")
            out={}
            for k,x in v.items():
                if type(k) is not str or not 1<=len(k)<=128:raise EvidenceInputError("canonical_key_invalid")
                charge(len(k)*12+3)
                out[k]=walk(x,depth+1)
            return out
        if t in (list,tuple):
            if len(v)>MAX_CANONICAL_NODES:raise EvidenceInputError("canonical_limit")
            return [walk(x,depth+1) for x in v]
        raise EvidenceInputError("canonical_type_invalid")
    return json.dumps(walk(value),ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def canonical_sha256(value):return sha256(canonical_bytes(value)).hexdigest()


def _strict_json_bytes(data,limit):
    if type(data) is not bytes or not 0<len(data)<=limit:raise EvidenceInputError("json_bytes_limit")
    def pairs(rows):
        out={}
        for k,v in rows:
            if k in out:raise ValueError("duplicate")
            out[k]=v
        return out
    def invalid(_):raise ValueError("unsupported_number")
    try:
        obj=json.loads(data.decode("utf8","strict"),object_pairs_hook=pairs,parse_constant=invalid,parse_float=invalid)
        if type(obj) is not dict:raise ValueError("object")
        return json.loads(canonical_bytes(obj))
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError):
        raise EvidenceInputError("json_invalid") from None


def _binding_valid(b):
    return (type(b) is dict and set(b)==_BINDING_KEYS and all(_id(b[k]) for k in _BINDING_IDS)
            and all(_sha(b[k]) for k in ("config_sha256","artifact_sha256","input_sha256"))
            and _int(b["seq"],1))


def _route_valid(route):
    if type(route) is not dict or set(route)!=_ROUTE_KEYS:return False
    source=route["source"];dst=route["destination"]
    if type(source) is not str or source not in _ROUTES or type(dst) is not str or dst!=_ROUTES[source]:return False
    count=route["bytes"];chars=route["chars"];units=route["utf16_units"]
    if not _int(count,1,10000):return False
    if chars is None or units is None:return chars is None and units is None
    return _int(chars,1,min(count,10000)) and _int(units,chars,min(2*chars,count,10000))


@dataclass(frozen=True,slots=True)
class Route:
    source:str
    destination:str
    signal_sha256:str
    bytes:int
    chars:int|None
    utf16_units:int|None

    def wire_route(self):
        return {"source":self.source,"destination":self.destination,"bytes":self.bytes,"chars":self.chars,"utf16_units":self.utf16_units}


@dataclass(frozen=True,slots=True)
class Selection:
    binding_sha256:str
    capture_sha256:str
    lifecycle_sha256:str
    lifecycle_created_ms:int
    max_lifecycle_age_ms:int
    max_receipt_age_ms:int

    @property
    def selection_sha256(self):return canonical_sha256({"schema":"hook-signal.selection.v1",**asdict(self)})


@dataclass(frozen=True,slots=True)
class HostReceipt:
    receipt_sha256:str
    receipt_id:str
    binding_sha256:str
    capture_sha256:str
    lifecycle_sha256:str
    route:Route
    witness_seq:int
    observed_ms:int


@dataclass(frozen=True,slots=True)
class RecordResult:
    accepted:bool
    reason:str
    receipt_status:str
    receipt_sha256:str|None
    host_observed_fixture:bool=False


@dataclass(frozen=True,slots=True)
class EvidenceResult:
    selection:Selection
    verdict:str
    reason:str
    receipt_status:str
    capture_status:str
    policy_status:str
    policy_reason:str
    predicted_routes:tuple[Route,...]
    observed_route:Route|None
    host_receipt:HostReceipt|None
    inspected_ms:int
    registered:bool=False
    started:bool=False
    ran:bool=False
    emitted:bool=False
    pending:bool=False
    deferred:bool=False
    late:bool=False
    truncated:bool=False
    session_closed:bool=False
    current_completion:bool=False
    simulated:bool=True
    actual_delivery:str="unknown"
    model_comprehension:str="unknown"
    host_authenticated:bool=False
    source_authenticated:bool=False
    action_authorized:bool=False
    enforcement_verified:bool=False
    live_ready:bool=False

    @property
    def predicted_route_count(self):return len(self.predicted_routes)
    @property
    def observed_route_count(self):return 1 if self.observed_route is not None else 0
    @property
    def host_observed_fixture(self):return self.observed_route is not None and self.verdict=="PASS"
    @property
    def all_predicted_routes_observed_fixture(self):
        return self.host_observed_fixture and self.predicted_route_count==1


def _parse_host_receipt(data,expected_sha,selection,binding):
    if not _sha(expected_sha):return None,"receipt_pin_missing"
    if type(data) is not bytes or not 0<len(data)<=MAX_RECEIPT_BYTES:return None,"receipt_invalid"
    digest=sha256(data).hexdigest()
    if not hmac.compare_digest(digest,expected_sha):return None,"receipt_pin_mismatch"
    if digest==selection.capture_sha256:return None,"receipt_not_distinct"
    try:wire=_strict_json_bytes(data,MAX_RECEIPT_BYTES)
    except EvidenceInputError:return None,"receipt_invalid"
    if (set(wire)!=_RECEIPT_KEYS or wire["schema"]!="hook-signal.host-receipt.v1" or wire["simulated"] is not True
            or wire["source_kind"]!="synthetic_host_observer" or wire["observation"]!="signal_observed"
            or not _id(wire["receipt_id"]) or not _sha(wire["capture_sha256"]) or not _sha(wire["lifecycle_sha256"])
            or not _sha(wire["signal_sha256"]) or not _binding_valid(wire["binding"]) or not _route_valid(wire["route"])
            or not _int(wire["witness_seq"],1,MAX_EVENTS) or not _int(wire["observed_ms"])):
        return None,"receipt_invalid"
    if wire["receipt_id"] in {binding[k] for k in ("lifecycle_id","session_id","event_id","hook_id","invocation_id")}:
        return None,"receipt_not_distinct"
    if (canonical_bytes(wire["binding"])!=canonical_bytes(binding) or wire["capture_sha256"]!=selection.capture_sha256
            or wire["lifecycle_sha256"]!=selection.lifecycle_sha256):
        return None,"receipt_binding_mismatch"
    return HostReceipt(digest,wire["receipt_id"],selection.binding_sha256,selection.capture_sha256,selection.lifecycle_sha256,
                       Route(signal_sha256=wire["signal_sha256"],**wire["route"]),wire["witness_seq"],wire["observed_ms"]),None


class EvidenceLedger:
    """One exact selected synthetic capture; independent receipt, no execution."""
    def __init__(self,*a,**kw):raise EvidenceInputError("use_from_selected")

    @classmethod
    def from_selected(cls,capture_bytes,*,expected_capture_sha256,expected_binding,lifecycle_events,lifecycle_created_ms,
                      expected_lifecycle_sha256,now_ms,max_lifecycle_age_ms=5000,max_receipt_age_ms=300000):
        """Reparse/predict and replay the explicitly pinned fixture inventory.

        Each raw lifecycle record carries explicit full binding. A mismatch
        rejects before digest calculation; the watchdog helper canonicalizes
        only the one selected exact scope. A malformed selection raises a
        fixed input error (no PASS). Exact invalid/truncated fixture captures
        remain HOLD. No actual host/source authentication is attempted.
        """
        if (not _sha(expected_capture_sha256) or not _sha(expected_lifecycle_sha256) or not _binding_valid(expected_binding)
                or not _int(lifecycle_created_ms) or not _int(now_ms,lifecycle_created_ms)
                or not _int(max_lifecycle_age_ms,1,MAX_LIFECYCLE_AGE_MS) or not _int(max_receipt_age_ms,1,MAX_AGE_MS)):
            raise EvidenceInputError("selected_context_invalid")
        if type(capture_bytes) is not bytes or len(capture_bytes)>MAX_CAPTURE_BYTES:
            raise EvidenceInputError("capture_bytes_limit")
        if type(lifecycle_events) not in (list,tuple) or not 0<=len(lifecycle_events)<=MAX_EVENTS:
            raise EvidenceInputError("lifecycle_inventory_limit")
        binding=json.loads(canonical_bytes(expected_binding))
        lifecycle_events=json.loads(canonical_bytes(lifecycle_events))
        from . import capture,lifecycle,policy
        binding_sha=canonical_sha256(binding)
        try:
            if policy.binding_fingerprint(binding)!=binding_sha:raise EvidenceInputError("binding_digest_mismatch")
        except (ValueError,TypeError,KeyError,OverflowError):
            raise EvidenceInputError("selected_binding_invalid") from None
        selected=Selection(binding_sha,expected_capture_sha256,expected_lifecycle_sha256,lifecycle_created_ms,max_lifecycle_age_ms,max_receipt_age_ms)
        ledger=object.__new__(cls)
        ledger._lock=threading.RLock();ledger._clock_floor=now_ms;ledger._clock_fault=False
        ledger._selection=selected;ledger._binding=binding
        ledger._state=None;ledger._life=None;ledger._initial_fault=None;ledger._receipt_fault=None;ledger._receipt=None
        ledger._routes=();ledger._capture_status="unknown";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown"
        ledger._parsed=None
        if sha256(capture_bytes).hexdigest()!=selected.capture_sha256:
            ledger._initial_fault="capture_pin_mismatch";ledger._policy_reason="capture_digest_mismatch"
            return ledger
        parsed=capture.parse_capture(capture_bytes)
        ledger._parsed=parsed
        if (type(parsed) is not capture.CaptureResult or parsed.capture_sha256!=selected.capture_sha256
                or type(parsed.status) is not str or parsed.status not in _CAPTURE_STATES):
            ledger._initial_fault="capture_invalid";return ledger
        ledger._capture_status=parsed.status
        if parsed.binding is not None:
            if type(parsed.binding) is not capture.Binding or canonical_bytes(asdict(parsed.binding))!=canonical_bytes(binding):
                ledger._initial_fault="capture_binding_mismatch"
        predicted=policy.predict_signal(capture_bytes,expected_binding=binding,expected_capture_sha256=selected.capture_sha256)
        if (type(predicted) is not policy.ProtocolResult or type(predicted.status) is not str or predicted.status not in _POLICY_STATES
                or type(predicted.reason) is not str or predicted.reason not in _POLICY_REASONS or predicted.simulated is not True
                or predicted.actual_delivery!="unknown" or predicted.model_comprehension!="unknown"
                or predicted.source_authenticated is not False or predicted.action_authorized is not False
                or predicted.enforcement_verified is not False or predicted.registration_observed is not False
                or predicted.execution_observed is not False or type(predicted.routes) is not tuple or len(predicted.routes)>3):
            ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
        ledger._policy_status=predicted.status;ledger._policy_reason=predicted.reason
        if predicted.status=="eligible_signal":
            if (predicted.capture_sha256!=selected.capture_sha256 or predicted.binding_sha256!=binding_sha
                    or type(predicted.binding) is not capture.Binding or canonical_bytes(asdict(predicted.binding))!=canonical_bytes(binding)
                    or parsed.status!="valid" or parsed.binding is None or not predicted.routes
                    or parsed.timing is None or parsed.process is None or parsed.process.state!="completed"
                    or parsed.stdout is None or parsed.stderr is None or parsed.stdout.truncated is not False or parsed.stderr.truncated is not False
                    or parsed.stdout.observed_bytes!=parsed.stdout.total_bytes or parsed.stderr.observed_bytes!=parsed.stderr.total_bytes
                    or parsed.output is None or parsed.output.shape not in ("structured","empty","plain")
                    or predicted.capture_status!=parsed.status or predicted.timing!=parsed.timing
                    or predicted.process_state!=parsed.process.state or predicted.exit_code!=parsed.process.exit_code
                    or predicted.output_shape!=parsed.output.shape
                    or binding["provider"]!="claude_code" or binding["harness_version"]!="2.1.358"
                    or binding["protocol_profile"]!="claude-code-hooks-docs-2026-12-31-subset-v1"
                    or binding["platform"] not in ("linux","macos","windows") or binding["event"]!="PostToolUse"
                    or binding["mode"]!="sync" or binding["on_failure"] not in ("continue","block","default")
                    or not _int(parsed.timing.started_ms) or not _int(parsed.timing.ended_ms)
                    or not _int(parsed.timing.timeout_ms,1,3_600_000)
                    or not parsed.timing.started_ms<=parsed.timing.ended_ms<=parsed.timing.started_ms+parsed.timing.timeout_ms):
                ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
            exit_code=parsed.process.exit_code
            # The reviewed policy is the predictor; independently prevent a
            # structurally matched but wrong channel/event from becoming host
            # observation. No callback/control instruction is ever interpreted.
            if (type(exit_code) is not int or exit_code not in (0,2)
                    or (exit_code==0 and (parsed.output.shape!="structured"
                        or not set(parsed.output.present_fields)<={"hookSpecificOutput.hookEventName","hookSpecificOutput.additionalContext","systemMessage"}))
                    or (exit_code==2 and (parsed.output.shape!="empty"
                        or type(parsed.stdout.signal) is not capture.Signal
                        or parsed.stdout.signal.nonblank is not False
                        or parsed.stdout.signal.sha256!=parsed.stdout.sha256
                        or type(parsed.stdout.signal.bytes) is not int
                        or parsed.stdout.signal.bytes!=parsed.stdout.observed_bytes))):
                ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
            routes=[];seen=set()
            for r in predicted.routes:
                if type(r) is not policy.ProspectiveSignal:ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
                rr=Route(r.source,r.destination,r.sha256,r.bytes,r.chars,r.utf16_units)
                if (not _sha(rr.signal_sha256) or not _route_valid(rr.wire_route()) or rr.source in seen
                        or (rr.source=="stderr_exit2")!=(exit_code==2)
                        or rr.source=="stdout_additional_context" and parsed.output.hook_event_name!="PostToolUse"):
                    ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
                # Match the actual exact typed parser channel, not a caller-
                # supplied policy label or output instruction.
                if rr.source=="stdout_additional_context":signal=parsed.output.additional_context
                elif rr.source=="stdout_system_message":signal=parsed.output.system_message
                else:signal=parsed.stderr.signal
                if (type(signal) is not capture.Signal or signal.nonblank is not True
                        or (signal.sha256,signal.bytes,signal.chars,signal.utf16_units)!=(rr.signal_sha256,rr.bytes,rr.chars,rr.utf16_units)):
                    ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger
                seen.add(rr.source);routes.append(rr)
            ledger._routes=tuple(routes)
        elif predicted.routes:
            ledger._initial_fault="policy_invalid";ledger._policy_status="unknown";ledger._policy_reason="capture_unknown";return ledger

        # Replay exact selected lifecycle. No untrusted source text or path.
        try:
            scope=lifecycle.Scope(capture.Binding(**binding))
            events=[]
            for raw in lifecycle_events:
                if (type(raw) is not dict or set(raw)!=_EVENT_KEYS or not _binding_valid(raw["binding"])
                        or not _int(raw["sequence"],1,MAX_EVENTS) or not _int(raw["observed_at_ms"],lifecycle_created_ms,now_ms)
                        or type(raw["kind"]) is not str or raw["kind"] not in _EVENT_KINDS
                        or (raw["capture_sha256"] is not None and not _sha(raw["capture_sha256"]))):
                    ledger._initial_fault="lifecycle_invalid";return ledger
                if canonical_bytes(raw["binding"])!=canonical_bytes(binding):
                    ledger._initial_fault="lifecycle_binding_mismatch";return ledger
                if raw["capture_sha256"] is not None and raw["capture_sha256"]!=selected.capture_sha256:
                    ledger._initial_fault="lifecycle_capture_mismatch";return ledger
                events.append(lifecycle.Event(scope,raw["sequence"],raw["observed_at_ms"],raw["kind"],raw["capture_sha256"]))
            limits=lifecycle.Limits()
            digest=lifecycle.lifecycle_fingerprint(scope,lifecycle_created_ms,tuple(events),max_age_ms=max_lifecycle_age_ms,limits=limits)
            if digest!=selected.lifecycle_sha256:
                ledger._initial_fault="lifecycle_pin_mismatch";return ledger
            state=lifecycle.create(scope,lifecycle_created_ms,max_age_ms=max_lifecycle_age_ms,limits=limits)
            for event in events:
                rec=lifecycle.record(state,event,capture=parsed if event.capture_sha256 is not None else None)
                state=rec.state
                if rec.accepted is not True:
                    ledger._state=state
                    if state is not None:
                        ledger._life=lifecycle.inspect(state,now_ms)
                        ledger._state=ledger._life.state
                    if ledger._initial_fault is None:ledger._initial_fault="lifecycle_invalid"
                    return ledger
            ledger._state=state
            ledger._life=lifecycle.inspect(state,now_ms)
            ledger._state=ledger._life.state
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            if ledger._initial_fault is None:ledger._initial_fault="lifecycle_invalid"
            return ledger
        return ledger

    @property
    def private_selection(self):return self._selection
    def private_binding(self):return json.loads(canonical_bytes(self._binding))

    def _advance(self,now_ms):
        if not _int(now_ms):return "clock_regression"  # malformed read is not a chronology event
        from . import lifecycle
        if now_ms<self._clock_floor:
            # A valid backwards timestamp is an exact same-attempt conflict.
            # Retain watchdog R2's held state and independently latch the
            # receipt view; returning to the previous time cannot revive it.
            self._clock_fault=True
            if self._state is not None:
                try:
                    self._life=lifecycle.inspect(self._state,now_ms)
                    self._state=self._life.state
                except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
                    pass  # local receipt clock latch still holds
            return "clock_regression"
        self._clock_floor=now_ms
        if self._state is None:return self._initial_fault or self._receipt_fault or ("clock_regression" if self._clock_fault else "lifecycle_invalid")
        try:
            life=lifecycle.inspect(self._state,now_ms)
            self._state=life.state;self._life=life
            if any(type(getattr(life,f,None)) is not bool for f in _LIFECYCLE_FLAGS):return "lifecycle_invalid"
            if (life.simulated is not True or life.host_delivery_observed is not False
                    or life.model_comprehension_verified is not False or life.authorized is not False or life.live_ready is not False):
                return "lifecycle_invalid"
            if self._initial_fault:return self._initial_fault
            if self._receipt_fault:return self._receipt_fault
            if self._clock_fault:return "clock_regression"
            if life.late:return "late_lifecycle"
            if life.session_closed:return "session_closed"
            if life.truncated:return "capture_truncated"
            if life.deferred or life.pending:return "deferred_lifecycle"
            if life.status=="stale":return "lifecycle_stale"
            if not life.current_completion:
                # A completed observation can age out. No actual clock trust.
                ended=getattr(life,"completion_observed_ms",None)
                if _int(ended) and now_ms-ended>self._selection.max_lifecycle_age_ms:return "lifecycle_stale"
                return "lifecycle_incomplete"
            if getattr(life,"latest_capture_sha256",None)!=self._selection.capture_sha256:return "lifecycle_capture_mismatch"
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            return "lifecycle_invalid"
        if self._capture_status!="valid":return "capture_ineligible"
        if self._policy_status!="eligible_signal" or not self._routes:return "policy_not_eligible"
        slot_seq=getattr(life,"host_slot_sequence",None);slot_ms=getattr(life,"host_slot_observed_ms",None)
        if slot_seq is None and slot_ms is None:return "host_slot_missing"
        complete_seq=getattr(life,"completion_sequence",None);complete_ms=getattr(life,"completion_observed_ms",None)
        if (not _int(slot_seq,1,MAX_EVENTS) or not _int(complete_seq,1,MAX_EVENTS) or slot_seq<=complete_seq
                or not _int(slot_ms) or not _int(complete_ms) or slot_ms<complete_ms or slot_ms>now_ms
                or self._parsed is None or self._parsed.timing is None
                or not _int(self._parsed.timing.ended_ms) or slot_ms<self._parsed.timing.ended_ms):
            return "lifecycle_invalid"
        return None

    def record_host_receipt(self,receipt_bytes,*,expected_receipt_sha256,now_ms):
        """Consume one explicit independently selected synthetic receipt."""
        with self._lock:
            reason=self._advance(now_ms)
            if reason:return RecordResult(False,reason,_REASON_TO_STATUS[reason],None)
            if self._receipt is not None:
                self._receipt_fault="receipt_replayed"
                return RecordResult(False,self._receipt_fault,"replayed",None)
            receipt,reason=_parse_host_receipt(receipt_bytes,expected_receipt_sha256,self._selection,self._binding)
            if reason is None:
                if receipt.route not in self._routes:reason="receipt_route_mismatch"
                elif (receipt.witness_seq!=self._life.host_slot_sequence or receipt.observed_ms!=self._life.host_slot_observed_ms
                        or receipt.observed_ms>now_ms):reason="receipt_slot_mismatch"
                elif now_ms-receipt.observed_ms>self._selection.max_receipt_age_ms:reason="receipt_stale"
            if reason is not None:
                self._receipt_fault=reason
                return RecordResult(False,reason,_REASON_TO_STATUS[reason],None)
            self._receipt=receipt
            return RecordResult(True,"current_fixture_host_receipt","observed_fixture",receipt.receipt_sha256,True)

    def inspect(self,*,now_ms):
        """Current selected fixture result only; no real source/live claims."""
        with self._lock:
            reason=self._advance(now_ms)
            if reason is None:
                if self._receipt is None:reason="host_receipt_missing"
                elif now_ms-self._receipt.observed_ms>self._selection.max_receipt_age_ms:reason="receipt_stale"
                else:reason="current_fixture_host_receipt"
            observed=self._receipt.route if reason=="current_fixture_host_receipt" else None
            flags={f:getattr(self._life,f,False) is True for f in _LIFECYCLE_FLAGS}
            if self._initial_fault or reason in ("clock_regression","lifecycle_invalid","lifecycle_stale","late_lifecycle","session_closed"):
                flags["current_completion"]=False
            return EvidenceResult(self._selection,"PASS" if observed is not None else "HOLD",reason,_REASON_TO_STATUS[reason],
                                  self._capture_status,self._policy_status,self._policy_reason,self._routes,observed,
                                  self._receipt if observed is not None else None,now_ms if _int(now_ms) else self._clock_floor,**flags)

    def public_report(self,*,now_ms,alias_key):
        if type(alias_key) is not bytes or not 32<=len(alias_key)<=64:raise EvidenceInputError("alias_key_invalid")
        r=self.inspect(now_ms=now_ms);s=r.selection
        seen={}
        def alias(domain,*values):
            material=canonical_bytes(["hook-signal.evidence-public-alias.v1",domain,s.selection_sha256,*values])
            result="hs-"+domain+"-"+hmac.new(alias_key,material,"sha256").hexdigest()
            old=seen.get(result)
            if old is not None and old!=material:raise EvidenceInputError("public_alias_collision")
            seen[result]=material;return result
        def route(row):
            return {"route_alias":alias("route",row.source,row.destination,row.signal_sha256,row.bytes,row.chars,row.utf16_units),
                    "signal_alias":alias("signal",row.source,row.destination,row.signal_sha256),
                    **row.wire_route()}
        return {"schema":"hook-signal.evidence-public.v1","mode":"offline_fixture","simulated":True,
                "verdict":r.verdict,"receipt_status":r.receipt_status,"reason":r.reason,"capture_status":r.capture_status,
                "policy_status":r.policy_status,"policy_reason":r.policy_reason,
                "predicted_route_count":r.predicted_route_count,"observed_route_count":r.observed_route_count,
                "predicted_routes":[route(x) for x in r.predicted_routes],"observed_route":route(r.observed_route) if r.observed_route else None,
                "scope_alias":alias("scope",s.binding_sha256),"capture_alias":alias("capture",s.capture_sha256),
                "lifecycle_alias":alias("lifecycle",s.lifecycle_sha256),
                "receipt_alias":alias("receipt",r.host_receipt.receipt_sha256) if r.host_receipt else None,
                "host_observed_fixture":r.host_observed_fixture,"all_predicted_routes_observed_fixture":r.all_predicted_routes_observed_fixture,
                **{f:getattr(r,f) for f in _LIFECYCLE_FLAGS},
                "actual_delivery":"unknown","model_comprehension":"unknown","host_authenticated":False,
                "source_authenticated":False,"action_authorized":False,"enforcement_verified":False,"live_ready":False}
