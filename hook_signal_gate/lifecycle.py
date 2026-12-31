"""Exact, bounded synthetic hook lifecycle chronology. No execution or delivery.

The separate capture parser returns observations, not proof of registration,
start, host delivery, enforcement, model comprehension or permissions. A caller
pins an explicit lifecycle declaration and exact capture bytes independently.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import re

from .capture import (Binding, CaptureResult, Timing, Process, Stream, Output,
                      Signal, MAX_CAPTURE_BYTES, MAX_STREAM_BYTES, MAX_TOTAL_STREAM_BYTES,
                      PROVIDER, HARNESS_VERSION, PROTOCOL_PROFILE, PLATFORMS, EVENTS, MODES, ON_FAILURE)

LIFECYCLE_PROFILE = 'synthetic-lifecycle-chronology-v1'
MAX_INTEGER = (1 << 53) - 1
MAX_EVENTS = 128
MAX_BYTES = 8 * 1024 * 1024
MAX_SPAN_MS = 3_600_000
MAX_AGE_MS = 300_000
DEFAULT_MAX_AGE_MS = 30_000
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z', re.ASCII)
_SHA = re.compile(r'[0-9a-f]{64}\Z', re.ASCII)
KINDS = frozenset(('registered','started','pending','deferred','completed','timeout',
                   'cancelled','launch_error','unknown','session_closed','host_observation_slot'))
_TERMINAL = frozenset(('completed','timeout','cancelled','launch_error','unknown'))
_CAPTURE_REQUIRED = _TERMINAL
_NO_CAPTURE = frozenset(('registered','started','deferred','session_closed','host_observation_slot'))
_FAULTS = frozenset(('sequence_conflict','sequence_gap','clock_rollback','event_budget','time_budget',
    'capture_byte_budget','invalid_event','unexpected_capture','capture_required','capture_identity_mismatch',
    'capture_metadata_invalid','capture_state_mismatch','capture_timing_mismatch','capture_replay',
    'capture_timeout_mismatch','registration_required','duplicate_registration','duplicate_start',
    'start_required','unexpected_pending','unexpected_deferred','unexpected_terminal','duplicate_completion',
    'duplicate_close','session_closed','host_slot_unavailable','duplicate_host_slot'))


@dataclass(frozen=True, slots=True)
class Scope:
    binding: Binding


@dataclass(frozen=True, slots=True)
class Limits:
    max_events: int = 64
    max_capture_bytes: int = 2 * 1024 * 1024
    max_span_ms: int = 300_000


@dataclass(frozen=True, slots=True)
class Event:
    scope: Scope
    sequence: int
    observed_at_ms: int
    kind: str
    capture_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class Entry:
    event: Event
    capture: CaptureResult | None


@dataclass(frozen=True, slots=True)
class State:
    scope: Scope
    created_ms: int
    max_age_ms: int
    limits: Limits
    history: tuple[Entry, ...] = ()
    clock_floor_ms: int = 0
    fault: str | None = None


@dataclass(frozen=True, slots=True)
class RecordResult:
    state: State | None
    accepted: bool
    reason: str


@dataclass(frozen=True, slots=True)
class Inspection:
    state: State | None
    status: str
    reason: str
    registered: bool = False
    started: bool = False
    ran: bool = False  # an explicit completed process capture, not merely start
    emitted: bool = False  # completed capture stdout/stderr bytes, NOT host delivery
    pending: bool = False
    deferred: bool = False
    late: bool = False
    truncated: bool = False
    session_closed: bool = False
    current_completion: bool = False
    capture_status: str | None = None
    process_state: str | None = None
    latest_capture_sha256: str | None = None
    completion_sequence: int | None = None
    completion_observed_ms: int | None = None
    completion_ended_ms: int | None = None
    host_slot_sequence: int | None = None
    host_slot_observed_ms: int | None = None
    closed_sequence: int | None = None
    closed_observed_ms: int | None = None
    accepted_events: int = 0
    total_capture_bytes: int = 0
    last_observed_ms: int | None = None
    # Chronology never manufactures a host receipt or authorization.
    simulated: bool = True
    host_delivery_observed: bool = False
    model_comprehension_verified: bool = False
    authorized: bool = False
    live_ready: bool = False


@dataclass(slots=True)
class _Facts:
    registered: bool = False
    registered_at: int | None = None
    started_at: int | None = None
    pending: bool = False
    deferred: bool = False
    terminal: str | None = None
    late: bool = False
    ran: bool = False
    last_capture: CaptureResult | None = None
    completion_sequence: int | None = None
    completion_observed_ms: int | None = None
    completion_ended_ms: int | None = None
    host_slot_sequence: int | None = None
    host_slot_observed_ms: int | None = None
    closed_sequence: int | None = None
    closed_observed_ms: int | None = None
    timeout_ms: int | None = None
    total_capture_bytes: int = 0
    last_observed_ms: int | None = None


class LifecycleError(ValueError):
    """Fixed low-detail error, never echo IDs or capture body."""


def _bad(reason):
    raise LifecycleError(reason)


def _int(value, low=0, high=MAX_INTEGER):
    return type(value) is int and low <= value <= high


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _binding_valid(b):
    return (type(b) is Binding
            and all(_id(getattr(b,k)) for k in ('provider','harness_version','protocol_profile','platform',
              'lifecycle_id','session_id','event_id','hook_id','invocation_id','event'))
            and all(_sha(getattr(b,k)) for k in ('config_sha256','artifact_sha256','input_sha256'))
            and _id(b.mode) and _id(b.on_failure) and _int(b.seq,1))


def _known_profile(b):
    return (b.provider==PROVIDER and b.harness_version==HARNESS_VERSION and b.protocol_profile==PROTOCOL_PROFILE
            and b.platform in PLATFORMS and b.event in EVENTS and b.mode in MODES and b.on_failure in ON_FAILURE)

def _scope_valid(scope):
    return type(scope) is Scope and _binding_valid(scope.binding)


def _limits_valid(limits):
    return (type(limits) is Limits and _int(limits.max_events,1,MAX_EVENTS)
            and _int(limits.max_capture_bytes,1,MAX_BYTES) and _int(limits.max_span_ms,1,MAX_SPAN_MS))


def _create_valid(scope,created_ms,max_age_ms,limits):
    return (_scope_valid(scope) and _int(created_ms) and _int(max_age_ms,1,MAX_AGE_MS) and _limits_valid(limits))


def create(scope: Scope, created_ms: int, *, max_age_ms: int=DEFAULT_MAX_AGE_MS,
           limits: Limits=Limits()) -> State:
    """Start a fresh isolated in-memory timeline; no persistent freshness."""
    if not _create_valid(scope,created_ms,max_age_ms,limits):
        _bad('invalid_lifecycle_scope_or_limits')
    return State(scope,created_ms,max_age_ms,limits,(),created_ms,None)


def _event_valid(event,scope):
    return (type(event) is Event and _scope_valid(event.scope) and event.scope==scope
            and _int(event.sequence,1,MAX_EVENTS) and _int(event.observed_at_ms)
            and type(event.kind) is str and event.kind in KINDS
            and (event.capture_sha256 is None or _sha(event.capture_sha256)))


def lifecycle_fingerprint(scope:Scope,created_ms:int,events:tuple[Event,...], *,
                          max_age_ms:int=DEFAULT_MAX_AGE_MS,limits:Limits=Limits()) -> str:
    """Exact declaration identity, not a verdict: even a gap/invalid transition
    can be hashed if its typed entries fit the inventory limits. Replay decides.
    """
    if (not _create_valid(scope,created_ms,max_age_ms,limits) or type(events) is not tuple
            or len(events)>limits.max_events or any(not _event_valid(e,scope) for e in events)):
        _bad('invalid_lifecycle_inventory')
    body={'schema':'hook-signal.lifecycle-inventory.v1','binding':asdict(scope.binding),
          'created_ms':created_ms,'max_age_ms':max_age_ms,'limits':asdict(limits),
          'events':[{'sequence':e.sequence,'observed_at_ms':e.observed_at_ms,
                     'kind':e.kind,'capture_sha256':e.capture_sha256} for e in events]}
    return sha256(json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()


def _signal_valid(value):
    return (type(value) is Signal and _sha(value.sha256) and _int(value.bytes,0,MAX_STREAM_BYTES)
            and _int(value.chars,0,value.bytes) and _int(value.utf16_units,value.chars,value.bytes)
            and type(value.nonblank) is bool)


def _stream_valid(value):
    if (type(value) is not Stream or not _sha(value.sha256) or not _int(value.observed_bytes,0,MAX_STREAM_BYTES)
            or not (value.total_bytes is None or _int(value.total_bytes,0,MAX_TOTAL_STREAM_BYTES))
            or type(value.truncated) is not bool):
        return False
    if value.truncated:
        return value.signal is None and (value.total_bytes is None or value.total_bytes>value.observed_bytes)
    return (value.total_bytes==value.observed_bytes and (value.signal is None or
        _signal_valid(value.signal) and value.signal.bytes==value.observed_bytes and value.signal.sha256==value.sha256))


def _output_metadata_valid(output):
    # Only closed metadata types from the reviewed parser; lifecycle does not
    # interpret fields or treat a shape/reason as permission/host delivery.
    return (type(output) is Output and _id(output.shape)
            and (output.hook_event_name is None or _id(output.hook_event_name))
            and all(x is None or _signal_valid(x) for x in
                    (output.additional_context,output.system_message,output.reason,output.stop_reason))
            and (output.decision is None or type(output.decision) is str and output.decision in ('block','approve'))
            and (output.permission_decision is None or type(output.permission_decision) is str and output.permission_decision in ('allow','deny','ask'))
            and (output.continue_flag is None or type(output.continue_flag) is bool)
            and type(output.present_fields) is tuple and len(output.present_fields)<=16 and all(_id(x) for x in output.present_fields))


def _check_capture(scope,event,capture,facts):
    if event.kind in _NO_CAPTURE:
        if capture is not None or event.capture_sha256 is not None:_bad('unexpected_capture')
        return
    if capture is None:
        if event.kind in _CAPTURE_REQUIRED or event.capture_sha256 is not None:_bad('capture_required')
        return  # a pending scheduler observation without process-capture proof
    if (type(capture) is not CaptureResult or not _sha(event.capture_sha256)
            or not _sha(capture.capture_sha256) or capture.capture_sha256!=event.capture_sha256
            or not _binding_valid(capture.binding) or capture.binding!=scope.binding):
        _bad('capture_identity_mismatch')
    if (type(capture.status) is not str or capture.status not in ('valid','unsupported')
            or (capture.status=='valid') is not _known_profile(capture.binding)
            or not _int(capture.byte_length,1,MAX_CAPTURE_BYTES) or not _id(capture.reason)
            or type(capture.timing) is not Timing or type(capture.process) is not Process
            or not _stream_valid(capture.stdout) or not _stream_valid(capture.stderr)
            or capture.byte_length<capture.stdout.observed_bytes+capture.stderr.observed_bytes
            or (not _output_metadata_valid(capture.output) if capture.status=='valid' else capture.output is not None)):
        _bad('capture_metadata_invalid')
    p,t=capture.process,capture.timing
    if type(p.state) is not str or p.state!=event.kind:
        _bad('capture_state_mismatch')
    if not ((t.started_ms is None or _int(t.started_ms)) and (t.ended_ms is None or _int(t.ended_ms))
            and _int(t.timeout_ms,1,MAX_SPAN_MS) and (p.exit_code is None or _int(p.exit_code,0,255))):
        _bad('capture_timing_mismatch')
    # Same virtual observation clock and exact explicit started witness.
    if (t.started_ms!=facts.started_at or (t.ended_ms is not None and t.ended_ms>event.observed_at_ms)
            or (t.started_ms is not None and t.started_ms>event.observed_at_ms)
            or (t.ended_ms is not None and facts.registered_at is not None and t.ended_ms<facts.registered_at)
            or (t.started_ms is not None and t.ended_ms is not None and t.ended_ms<t.started_ms)):
        _bad('capture_timing_mismatch')
    if facts.timeout_ms is not None and t.timeout_ms!=facts.timeout_ms:
        _bad('capture_timeout_mismatch')
    if event.kind=='completed':
        if t.started_ms is None or t.ended_ms is None or p.exit_code is None or t.ended_ms-t.started_ms>t.timeout_ms:
            _bad('capture_timing_mismatch')
    elif p.exit_code is not None:
        _bad('capture_timing_mismatch')
    elif event.kind=='timeout' and (t.started_ms is None or t.ended_ms is None or t.ended_ms-t.started_ms<t.timeout_ms):
        _bad('capture_timing_mismatch')
    elif event.kind=='pending' and (t.ended_ms is not None or (t.started_ms is None and (
            capture.stdout.observed_bytes or capture.stderr.observed_bytes or _truncated(capture)))):
        _bad('capture_timing_mismatch')
    elif event.kind=='cancelled' and (t.started_ms is None or t.ended_ms is None):
        _bad('capture_timing_mismatch')
    elif event.kind=='launch_error' and (t.started_ms is not None or t.ended_ms is None):
        _bad('capture_timing_mismatch')


def _truncated(capture):
    return capture is not None and (capture.stdout.truncated or capture.stderr.truncated)


def _emitted(capture):
    return (capture is not None and capture.process.state=='completed'
            and (capture.stdout.observed_bytes>0 or capture.stderr.observed_bytes>0))


def _completion_fresh(facts,now,max_age):
    return (facts.terminal=='completed' and facts.completion_observed_ms is not None
            and facts.last_capture is not None and facts.last_capture.status=='valid'
            and not _truncated(facts.last_capture) and not facts.late and facts.closed_sequence is None
            and facts.completion_ended_ms is not None and now-facts.completion_observed_ms<=max_age
            and now-facts.completion_ended_ms<=max_age)


def _apply(f,entry,state,seen_captures):
    e,c=entry.event,entry.capture
    kind=e.kind
    _check_capture(state.scope,e,c,f)
    if c is not None:
        if c.capture_sha256 in seen_captures:_bad('capture_replay')
        if f.total_capture_bytes+c.byte_length>state.limits.max_capture_bytes:_bad('capture_byte_budget')
    if kind=='registered':
        if f.registered:_bad('duplicate_registration')
        f.registered=True;f.registered_at=e.observed_at_ms
    elif not f.registered:
        _bad('registration_required')
    elif kind=='session_closed':
        if f.closed_sequence is not None:_bad('duplicate_close')
        f.closed_sequence=e.sequence;f.closed_observed_ms=e.observed_at_ms
    elif kind=='host_observation_slot':
        if f.host_slot_sequence is not None:_bad('duplicate_host_slot')
        if not _completion_fresh(f,e.observed_at_ms,state.max_age_ms) or not _emitted(f.last_capture):
            _bad('host_slot_unavailable')
        f.host_slot_sequence=e.sequence;f.host_slot_observed_ms=e.observed_at_ms
    elif kind=='completed':
        if f.started_at is None:_bad('start_required')
        if f.completion_sequence is not None or f.late:_bad('duplicate_completion')
        if f.closed_sequence is not None or f.terminal is not None:
            # Late capture was observed, but cannot rewrite a closed/failed
            # lifecycle or authorize a host slot. A prior timeout/cancel
            # remains the terminal process witness, not a retroactive success.
            f.late=True
            if f.terminal is None:f.ran=True
        else:
            f.terminal='completed';f.ran=True
            f.completion_sequence=e.sequence;f.completion_observed_ms=e.observed_at_ms;f.completion_ended_ms=c.timing.ended_ms
        f.pending=False;f.deferred=False
    elif f.closed_sequence is not None:
        _bad('session_closed')
    elif f.terminal is not None:
        _bad('unexpected_terminal')
    elif kind=='started':
        if f.started_at is not None:_bad('duplicate_start')
        f.started_at=e.observed_at_ms;f.pending=False;f.deferred=False
    elif kind=='pending':
        if f.started_at is None:
            # Registration-only selected pending snapshot is not child start.
            if c is None:_bad('capture_required')
        elif state.scope.binding.mode!='async':_bad('unexpected_pending')
        f.pending=True
    elif kind=='deferred':
        if f.started_at is None:_bad('start_required')
        if state.scope.binding.mode!='async':_bad('unexpected_deferred')
        f.pending=True;f.deferred=True
    elif kind in ('timeout','cancelled','launch_error','unknown'):
        if kind in ('timeout','cancelled') and f.started_at is None:_bad('start_required')
        f.terminal=kind;f.pending=False;f.deferred=False
    else:
        _bad('invalid_event')
    if c is not None:
        seen_captures.add(c.capture_sha256)
        f.total_capture_bytes+=c.byte_length
        f.last_capture=c
        f.timeout_ms=c.timing.timeout_ms
    f.last_observed_ms=e.observed_at_ms


def _derive(state):
    if (type(state) is not State or not _create_valid(state.scope,state.created_ms,state.max_age_ms,state.limits)
            or not _int(state.clock_floor_ms,state.created_ms) or type(state.history) is not tuple
            or len(state.history)>state.limits.max_events or
            not (state.fault is None or type(state.fault) is str and state.fault in _FAULTS)):
        _bad('invalid_state')
    f=_Facts();seen=set();last=state.created_ms
    for i,entry in enumerate(state.history,1):
        if type(entry) is not Entry or not _event_valid(entry.event,state.scope):_bad('invalid_state')
        e=entry.event
        if e.sequence!=i or not last<=e.observed_at_ms<=state.clock_floor_ms or e.observed_at_ms-state.created_ms>state.limits.max_span_ms:
            _bad('invalid_state')
        _apply(f,entry,state,seen);last=e.observed_at_ms
    return f


def record(state:State,event:Event,*,capture:CaptureResult|None=None)->RecordResult:
    """Validate one replay-safe observation; explicit foreign input never poisons scope.

    On an exact same-scope chronology contradiction, retire the current view
    rather than retaining a possibly stale green. No arbitrary execution.
    """
    try:_derive(state)
    except (LifecycleError,TypeError,AttributeError,ValueError):return RecordResult(None,False,'invalid_state')
    if type(event) is not Event or not _scope_valid(event.scope):return RecordResult(state,False,'invalid_event')
    if event.scope!=state.scope:return RecordResult(state,False,'foreign_scope')
    if state.fault is not None:return RecordResult(state,False,'lifecycle_held')
    def fail(reason):return RecordResult(replace(state,fault=reason),False,reason)
    if not _event_valid(event,state.scope):return fail('invalid_event')
    if event.sequence<=len(state.history):
        # Exact duplicate no progress, no freshness refresh. Conflict latches hold.
        previous=state.history[event.sequence-1]
        if event==previous.event:
            if capture is None and previous.capture is None:return RecordResult(state,False,'duplicate')
            if type(capture) is CaptureResult and type(previous.capture) is CaptureResult:
                try:
                    prefix=_derive(replace(state,history=state.history[:event.sequence-1]))
                    _check_capture(state.scope,event,capture,prefix)
                    if asdict(capture)==asdict(previous.capture):return RecordResult(state,False,'duplicate')
                except (LifecycleError,TypeError,AttributeError,ValueError):pass
        return fail('sequence_conflict')
    if event.sequence!=len(state.history)+1:return fail('sequence_gap')
    if event.observed_at_ms<state.clock_floor_ms:return fail('clock_rollback')
    if len(state.history)>=state.limits.max_events:return fail('event_budget')
    if event.observed_at_ms-state.created_ms>state.limits.max_span_ms:return fail('time_budget')
    pending=replace(state,history=(*state.history,Entry(event,capture)),clock_floor_ms=event.observed_at_ms)
    try:_derive(pending)
    except LifecycleError as e:return fail(str(e) if str(e) in _FAULTS else 'invalid_event')
    except (TypeError,AttributeError,ValueError):return fail('invalid_event')
    return RecordResult(pending,True,'recorded')


def inspect(state:State,now_ms:int)->Inspection:
    """Current projection using explicit monotonic virtual time; retain returned state.

    Scope chronology is in-memory only. No historical cache can claim fresh
    completion, even if a later host slot/session closure updates event time.
    """
    try:f=_derive(state)
    except (LifecycleError,TypeError,AttributeError,ValueError):return Inspection(None,'unknown','invalid_state')
    if not _int(now_ms):return Inspection(state,'unknown','invalid_clock')
    if now_ms<state.clock_floor_ms:
        # A genuine rollback is a same-timeline contradiction, not a fresh
        # read. Retaining the returned state cannot re-promote cached evidence.
        held=replace(state,fault=state.fault or 'clock_rollback')
        return Inspection(held,'unknown','clock_rollback')
    new=replace(state,clock_floor_ms=now_ms)
    c=f.last_capture
    current=_completion_fresh(f,now_ms,state.max_age_ms)
    if state.fault is not None:status,reason,current='unknown',state.fault,False
    elif now_ms-state.created_ms>state.limits.max_span_ms:status,reason,current='unknown','time_budget_elapsed',False
    elif f.last_observed_ms is None:status,reason,current='unknown','no_observations',False
    elif now_ms-(f.completion_ended_ms if f.completion_ended_ms is not None else f.last_observed_ms)>state.max_age_ms:
        status,reason,current='stale','observation_stale',False
    elif f.late:status,reason,current='late','late_capture_observed',False
    elif f.closed_sequence is not None:status,reason,current='session_closed','session_close_observed',False
    elif f.terminal=='completed':
        if _truncated(c):status,reason,current='truncated','capture_truncated',False
        elif c.status!='valid':status,reason,current='unknown','capture_profile_unsupported',False
        elif _emitted(c):status,reason='emitted','output_bytes_captured'
        else:status,reason='ran','completed_capture_no_output'
    elif f.terminal is not None:status,reason,current=f.terminal,'process_state_observed',False
    elif f.deferred:status,reason='deferred','async_deferred_observed'
    elif f.pending and f.started_at is None:status,reason='registered','registered_no_start_observed'
    elif f.pending:status,reason='pending','async_pending_observed'
    elif f.started_at is not None:status,reason='started','start_observed'
    else:status,reason='registered','registration_observed'
    return Inspection(new,status,reason,f.registered,f.started_at is not None,f.ran,_emitted(c),
        f.pending,f.deferred,f.late,_truncated(c),f.closed_sequence is not None,current,
        c.status if c else None,c.process.state if c else None,c.capture_sha256 if c else None,
        f.completion_sequence,f.completion_observed_ms,f.completion_ended_ms,f.host_slot_sequence,f.host_slot_observed_ms,
        f.closed_sequence,f.closed_observed_ms,len(state.history),f.total_capture_bytes,f.last_observed_ms)
