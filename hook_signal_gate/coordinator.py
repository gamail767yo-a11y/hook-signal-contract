"""Compose independently selected capture, chronology, protocol and host receipt.

The reviewed modules are rerun on exact selected bytes. Documented protocol
eligibility and a separate synthetic host observer are different facts;
none represents actual host delivery, model understanding or authority.
"""
from __future__ import annotations
from dataclasses import asdict
import hashlib
import hmac
import secrets
import re
from .fixtures import VERSION,PROFILE,canonical_json,sha
from .selection import check_bundle,strict_json,SelectionError

_SCHEMA="hook-signal.composed-public.v1"
_FLAGS=("registered","started","ran","emitted","pending","deferred","late","truncated","session_closed","current_completion")
_NO_AUTH=("host_authenticated","source_authenticated","action_authorized","enforcement_verified","live_ready")
_ROUTES={"stdout_additional_context":"model_context","stdout_system_message":"user_warning","stderr_exit2":"model_feedback"}
_POLICY_STATES={"eligible_signal","not_routed","unknown"}
_POLICY_REASONS={"invalid_expected_binding","invalid_expected_capture_sha256","capture_digest_mismatch","capture_parser_unavailable",
    "capture_invalid","capture_unsupported","capture_unknown","binding_mismatch","profile_not_modeled","event_not_modeled",
    "async_not_modeled","process_not_completed","timing_unknown","deadline_exceeded","capture_incomplete","output_unavailable",
    "malformed_output","multiple_output","event_mismatch","unsupported_output","unsupported_control_fields","signal_limit_or_invalid",
    "exit_not_modeled","mixed_exit2_output","no_modeled_signal","exit0_stderr_not_routed","exit0_plain_stdout_not_routed",
    "exit2_no_nonblank_stderr","posttooluse_exit0_json_routes","posttooluse_exit2_feedback"}
_REASONS={"current_fixture_host_receipt":"observed_fixture","host_receipt_missing":"missing","host_slot_missing":"missing",
    "capture_pin_mismatch":"foreign","capture_binding_mismatch":"foreign","lifecycle_pin_mismatch":"foreign","lifecycle_binding_mismatch":"foreign",
    "lifecycle_capture_mismatch":"foreign","receipt_binding_mismatch":"foreign","receipt_route_mismatch":"foreign",
    "receipt_pin_missing":"invalid","receipt_pin_mismatch":"invalid","receipt_invalid":"invalid","receipt_not_distinct":"invalid",
    "receipt_replayed":"replayed","receipt_slot_mismatch":"late","session_closed":"late","late_lifecycle":"late",
    "receipt_stale":"stale","lifecycle_stale":"stale","clock_regression":"stale","capture_ineligible":"ineligible",
    "policy_not_eligible":"ineligible","lifecycle_incomplete":"ineligible","capture_truncated":"ineligible","deferred_lifecycle":"ineligible",
    "lifecycle_invalid":"unknown","policy_invalid":"unknown","capture_invalid":"unknown"}
_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)

class IntegrationError(SelectionError):
    """Fixed diagnostic. Never echo private selected content."""

def _ok(x,reason):
    if x is not True:raise IntegrationError(reason)
def _eq(a,b):return canonical_json(a)==canonical_json(b)
def _int(x,lo=0,hi=(1<<53)-1):return type(x) is int and lo<=x<=hi
def _digest(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _id(x):return type(x) is str and _ID.fullmatch(x) is not None

def _route(r):
    return {"source":r.source,"destination":r.destination,"bytes":r.bytes,"chars":r.chars,"utf16_units":r.utf16_units}
def _same_route(a,b):
    return _eq({"signal_sha256":a.signal_sha256,**_route(a)},{"signal_sha256":b.signal_sha256,**_route(b)})

def _model_direct(capture,policy,decl,raw):
    p=capture.parse_capture(raw)
    _ok(type(p) is capture.CaptureResult and type(p.status) is str and p.status in ("valid","unsupported","invalid") and
        _int(p.byte_length) and p.byte_length==len(raw) and
        (p.capture_sha256==decl["capture_sha256"] or p.status=="invalid" and p.capture_sha256 is None),
        "capture_identity_mismatch")
    matched=p.binding is not None and type(p.binding) is capture.Binding and _eq(asdict(p.binding),decl["binding"])
    q=policy.predict_signal(raw,expected_binding=decl["binding"],expected_capture_sha256=decl["capture_sha256"])
    _ok(type(q) is policy.ProtocolResult and type(q.status) is str and q.status in _POLICY_STATES and
        type(q.reason) is str and q.reason in _POLICY_REASONS and q.simulated is True and
        q.actual_delivery=="unknown" and q.model_comprehension=="unknown" and
        all(getattr(q,f) is False for f in ("source_authenticated","action_authorized","enforcement_verified","registration_observed","execution_observed"))
        and type(q.routes) is tuple and len(q.routes)<=3,"protocol_identity_mismatch")
    if q.status=="eligible_signal":
        _ok(matched and p.status=="valid" and p.process.state=="completed" and decl["binding"]["mode"]=="sync" and
            decl["binding"]["event"]=="PostToolUse" and decl["binding"]["harness_version"]==VERSION and
            decl["binding"]["protocol_profile"]==PROFILE and p.stdout.truncated is False and p.stderr.truncated is False and
            q.capture_sha256==decl["capture_sha256"] and q.binding_sha256==sha(canonical_json(decl["binding"])) and
            type(q.binding) is capture.Binding and _eq(asdict(q.binding),decl["binding"]) and len(q.routes)>0,
            "protocol_eligibility_mismatch")
        # The reviewed route projection must cover the entire eligible set
        # encoded by the actual selected output, not an arbitrary subset.
        # Equal payload hashes do not merge separate user/model channels.
        def limited(signal):
            return (type(signal) is capture.Signal and type(signal.nonblank) is bool and
                    _digest(signal.sha256) and _int(signal.bytes,0,10000) and
                    _int(signal.chars,0,10000) and _int(signal.utf16_units,0,10000))
        if p.process.exit_code==0:
            allowed={"hookSpecificOutput.hookEventName","hookSpecificOutput.additionalContext","systemMessage"}
            fields=p.output.present_fields
            _ok(p.output.shape=="structured" and type(fields) is tuple and set(fields)<=allowed and
                len(set(fields))==len(fields) and all(getattr(p.output,k) is None for k in
                ("decision","permission_decision","continue_flag","reason","stop_reason")) and
                (p.output.additional_context is None or p.output.hook_event_name=="PostToolUse") and
                (p.output.additional_context is not None)==("hookSpecificOutput.additionalContext" in fields) and
                (p.output.system_message is not None)==("systemMessage" in fields) and
                (p.output.hook_event_name is not None)==("hookSpecificOutput.hookEventName" in fields) and
                (p.output.hook_event_name is None or p.output.hook_event_name=="PostToolUse") and
                q.reason=="posttooluse_exit0_json_routes","protocol_route_inventory_mismatch")
            sources=[]
            for sig,source in ((p.output.additional_context,"stdout_additional_context"),(p.output.system_message,"stdout_system_message")):
                if sig is not None:
                    _ok(limited(sig),"protocol_route_inventory_mismatch")
                    if sig.nonblank:sources.append(source)
        elif p.process.exit_code==2:
            _ok(p.output.shape=="empty" and limited(p.stdout.signal) and p.stdout.signal.nonblank is False and
                p.stdout.signal.bytes==p.stdout.observed_bytes==p.stdout.total_bytes and p.stdout.signal.sha256==p.stdout.sha256 and
                limited(p.stderr.signal) and p.stderr.signal.nonblank is True and
                q.reason=="posttooluse_exit2_feedback","protocol_route_inventory_mismatch")
            sources=["stderr_exit2"]
        else:raise IntegrationError("protocol_route_inventory_mismatch")
        _ok([row.source for row in q.routes if type(row) is policy.ProspectiveSignal]==sources and
            len(q.routes)==len(sources),"protocol_route_inventory_mismatch")
    else:_ok(not q.routes,"protocol_unknown_has_routes")
    seen=set()
    for row in q.routes:
        _ok(type(row) is policy.ProspectiveSignal and type(row.source) is str and row.source in _ROUTES and
            row.destination==_ROUTES[row.source] and row.source not in seen and _digest(row.sha256) and
            _int(row.bytes,1,10000) and _int(row.chars,1,10000) and _int(row.utf16_units,1,10000),"invalid_protocol_route")
        signal={"stdout_additional_context":p.output.additional_context,"stdout_system_message":p.output.system_message,
                "stderr_exit2":p.stderr.signal}[row.source]
        _ok(type(signal) is capture.Signal and signal.nonblank is True and
            _eq([signal.sha256,signal.bytes,signal.chars,signal.utf16_units],[row.sha256,row.bytes,row.chars,row.utf16_units]),
            "protocol_signal_identity_mismatch")
        seen.add(row.source)
    return p,matched,q

def _replay_life(capture,lifecycle,decl,p,matched):
    # Registration and start are independent explicit observations even if
    # a subsequent capture is foreign/invalid. Preserve only accepted prefix
    # facts, never treat an interrupted or duplicate inventory as complete.
    if p.capture_sha256 is None:return None,False
    scope=lifecycle.Scope(capture.Binding(**decl["binding"]))
    seq=tuple(lifecycle.Event(scope,x["sequence"],x["observed_at_ms"],x["kind"],x["capture_sha256"]) for x in decl["events"])
    if any(e.observed_at_ms>decl["now_ms"] or e.observed_at_ms<decl["created_ms"] or e.kind not in lifecycle.KINDS or
           e.sequence>64 or (e.capture_sha256 is not None and e.capture_sha256!=decl["capture_sha256"]) for e in seq):
        return None,False
    accepted=True;accepted_rows=[]
    try:
        _ok(lifecycle.lifecycle_fingerprint(scope,decl["created_ms"],seq,max_age_ms=decl["max_lifecycle_age_ms"],
                limits=lifecycle.Limits())==decl["lifecycle_sha256"],"lifecycle_digest_mismatch")
        state=lifecycle.create(scope,decl["created_ms"],max_age_ms=decl["max_lifecycle_age_ms"],limits=lifecycle.Limits())
        for event in seq:
            rec=lifecycle.record(state,event,capture=p if event.capture_sha256 is not None else None)
            _ok(type(rec) is lifecycle.RecordResult and type(rec.accepted) is bool,"invalid_lifecycle_record")
            state=rec.state
            if not rec.accepted:
                accepted=False
                if state is None:return None,False
                break
            accepted_rows.append(event)
        observed=lifecycle.inspect(state,decl["now_ms"])
    except lifecycle.LifecycleError:return None,False
    _ok(type(observed) is lifecycle.Inspection and all(type(getattr(observed,k)) is bool for k in _FLAGS) and
        observed.simulated is True and observed.authorized is False and observed.live_ready is False and
        observed.host_delivery_observed is False and observed.model_comprehension_verified is False,"lifecycle_result_identity")
    # Do not accept a derived slot or completion merely because the same
    # lifecycle accessor emitted it twice. Bind to the exact accepted rows
    # and immutable selected capture in the independently replayed state.
    _ok(type(observed.state) is lifecycle.State and _eq(asdict(observed.state.scope),asdict(scope)) and
        type(observed.state.history) is tuple and len(observed.state.history)==len(accepted_rows) and
        type(observed.accepted_events) is int and observed.accepted_events==len(accepted_rows),
        "lifecycle_observation_inventory_mismatch")
    for entry,row in zip(observed.state.history,accepted_rows):
        _ok(type(entry) is lifecycle.Entry and type(entry.event) is lifecycle.Event and _eq(asdict(entry.event),asdict(row)) and
            (entry.capture is None if row.capture_sha256 is None else type(entry.capture) is capture.CaptureResult and
             _eq(asdict(entry.capture),asdict(p))),"lifecycle_observation_inventory_mismatch")
    complete=None;closed=None;slot=None;last_capture=None;terminal=None;late=False
    for row in accepted_rows:
        if row.capture_sha256 is not None:last_capture=row
        if row.kind=="session_closed":closed=row
        elif row.kind=="host_observation_slot":slot=row
        elif row.kind=="completed":
            if closed is not None or terminal is not None:late=True
            else:complete=row;terminal="completed"
        elif row.kind in ("timeout","cancelled","launch_error","unknown"):terminal=row.kind
    def identity(row):return (row.sequence,row.observed_at_ms) if row is not None else (None,None)
    _ok(_eq([observed.completion_sequence,observed.completion_observed_ms],list(identity(complete))) and
        _eq([observed.host_slot_sequence,observed.host_slot_observed_ms],list(identity(slot))) and
        _eq([observed.closed_sequence,observed.closed_observed_ms],list(identity(closed))) and
        _eq(observed.completion_ended_ms,p.timing.ended_ms if complete else None) and
        _eq(observed.latest_capture_sha256,last_capture.capture_sha256 if last_capture else None) and
        _eq(observed.last_observed_ms,accepted_rows[-1].observed_at_ms if accepted_rows else None) and
        observed.registered is any(row.kind=="registered" for row in accepted_rows) and
        observed.started is any(row.kind=="started" for row in accepted_rows) and
        observed.session_closed is (closed is not None) and observed.late is late,
        "lifecycle_observation_inventory_mismatch")
    current=(complete is not None and closed is None and not late and p.status=="valid" and
        p.stdout.truncated is False and p.stderr.truncated is False and observed.state.fault is None and
        decl["now_ms"]-complete.observed_at_ms<=decl["max_lifecycle_age_ms"] and
        decl["now_ms"]-p.timing.ended_ms<=decl["max_lifecycle_age_ms"] and
        decl["now_ms"]-decl["created_ms"]<=observed.state.limits.max_span_ms)
    _ok(observed.current_completion is current,"lifecycle_completion_identity_mismatch")
    return observed,accepted

def _eligible_receipt(decl,raw,life,q,p,matched,inventory_accepted):
    # Independent check of one exact selected synthetic witness, no generated
    # receipt and no implicit host slot. A pin alone cannot make it eligible.
    if raw is None or not inventory_accepted or not matched or p.status!="valid" or life is None or q.status!="eligible_signal" or not life.current_completion:
        return None,None
    if life.session_closed or life.late or life.pending or life.deferred or life.truncated:return None,None
    if life.latest_capture_sha256!=decl["capture_sha256"]:return None,None
    slot=life.host_slot_sequence;time=life.host_slot_observed_ms
    if not _int(slot,1,64) or not _int(time) or not _int(life.completion_sequence,1,64) or not _int(life.completion_observed_ms) or not _int(p.timing.ended_ms):return None,None
    if not life.completion_sequence<slot or not max(life.completion_observed_ms,p.timing.ended_ms)<=time<=decl["now_ms"]:return None,None
    if decl["now_ms"]-time>decl["max_receipt_age_ms"]:return None,None
    try:w=strict_json(raw,32*1024)
    except SelectionError:return None,None
    keys={"schema","simulated","source_kind","receipt_id","binding","capture_sha256","lifecycle_sha256","signal_sha256","route","observation","witness_seq","observed_ms"}
    if set(w)!=keys or w["schema"]!="hook-signal.host-receipt.v1" or w["simulated"] is not True or w["source_kind"]!="synthetic_host_observer" or w["observation"]!="signal_observed":return None,None
    if not _id(w["receipt_id"]) or w["receipt_id"] in {decl["binding"][k] for k in ("lifecycle_id","session_id","event_id","hook_id","invocation_id")}:return None,None
    if not _eq(w["binding"],decl["binding"]) or w["capture_sha256"]!=decl["capture_sha256"] or w["lifecycle_sha256"]!=decl["lifecycle_sha256"]:return None,None
    if not _int(w["witness_seq"],1,64) or not _int(w["observed_ms"]) or w["witness_seq"]!=slot or w["observed_ms"]!=time:return None,None
    if sha(raw)!=decl["host_receipt_sha256"] or sha(raw)==decl["capture_sha256"]:return None,None
    matches=[x for x in q.routes if x.sha256==w["signal_sha256"] and _eq(_route(x),w["route"])]
    return (w,matches[0]) if len(matches)==1 else (None,None)

def _verify_result(evidence,ledger,r,record,p,matched,q,life,decl,receipt,witness,observed):
    sel=ledger.private_selection
    _ok(type(sel) is evidence.Selection and _eq(asdict(sel),{"binding_sha256":sha(canonical_json(decl["binding"])),
        "capture_sha256":decl["capture_sha256"],"lifecycle_sha256":decl["lifecycle_sha256"],"lifecycle_created_ms":decl["created_ms"],
        "max_lifecycle_age_ms":decl["max_lifecycle_age_ms"],"max_receipt_age_ms":decl["max_receipt_age_ms"]}) and
        _eq(ledger.private_binding(),decl["binding"]),"evidence_selection_identity_mismatch")
    _ok(type(r) is evidence.EvidenceResult and type(r.selection) is evidence.Selection and _eq(asdict(r.selection),asdict(sel)) and
        type(r.inspected_ms) is int and r.inspected_ms==decl["now_ms"] and r.simulated is True and
        r.actual_delivery=="unknown" and r.model_comprehension=="unknown" and all(getattr(r,f) is False for f in _NO_AUTH) and
        type(r.reason) is str and r.reason in _REASONS and r.receipt_status==_REASONS[r.reason],"evidence_result_identity_mismatch")
    _ok(all(getattr(r,k) is (getattr(life,k) if life else False) for k in _FLAGS),"evidence_lifecycle_projection_mismatch")
    if p.capture_sha256 is not None:
        expected_policy=q.status if matched or p.binding is None else "unknown"
        expected_reason=q.reason if matched or p.binding is None else "binding_mismatch"
        _ok(r.capture_status==p.status and r.policy_status==expected_policy and r.policy_reason==expected_reason,
            "evidence_protocol_projection_mismatch")
        _ok(type(r.predicted_routes) is tuple and len(r.predicted_routes)==len(q.routes),"evidence_route_inventory_mismatch")
        for a,b in zip(r.predicted_routes,q.routes):
            _ok(type(a) is evidence.Route and _same_route(a,b),"evidence_route_identity_mismatch")
    else:_ok(r.capture_status=="unknown" and not r.predicted_routes,"unbounded_capture_evidence")
    accepted=observed is not None
    _ok(r.verdict==("PASS" if accepted else "HOLD") and r.host_observed_fixture is accepted and
        type(r.predicted_route_count) is int and r.predicted_route_count==len(r.predicted_routes) and
        type(r.observed_route_count) is int and r.observed_route_count==int(accepted) and
        r.all_predicted_routes_observed_fixture is (accepted and len(q.routes)==1),"evidence_observation_mismatch")
    if receipt is None:_ok(record is None,"unexpected_receipt_record")
    else:
        _ok(type(record) is evidence.RecordResult and record.accepted is accepted and record.host_observed_fixture is accepted and
            record.reason==r.reason and record.receipt_status==r.receipt_status and
            record.receipt_sha256==(decl["host_receipt_sha256"] if accepted else None),"receipt_record_identity_mismatch")
    if accepted:
        _ok(r.reason=="current_fixture_host_receipt" and r.receipt_status=="observed_fixture" and
            type(r.observed_route) is evidence.Route and _same_route(r.observed_route,observed) and
            type(r.host_receipt) is evidence.HostReceipt and _same_route(r.host_receipt.route,observed),
            "receipt_observation_identity_mismatch")
        h=r.host_receipt
        _ok(_eq([h.receipt_sha256,h.receipt_id,h.binding_sha256,h.capture_sha256,h.lifecycle_sha256,h.witness_seq,h.observed_ms],
                [decl["host_receipt_sha256"],witness["receipt_id"],sel.binding_sha256,sel.capture_sha256,sel.lifecycle_sha256,
                 witness["witness_seq"],witness["observed_ms"]]),"receipt_exact_witness_mismatch")
    else:_ok(r.observed_route is None and r.host_receipt is None,"unverified_receipt_projection")
    return sel

def _validate_public(projected,r,sel,key):
    seen={}
    def alias(domain,*values):
        material=canonical_json(["hook-signal.evidence-public-alias.v1",domain,sel.selection_sha256,*values])
        a="hs-"+domain+"-"+hmac.new(key,material,"sha256").hexdigest()
        _ok(a not in seen or seen[a]==material,"public_alias_collision")
        seen[a]=material;return a
    def route(x):
        return {"route_alias":alias("route",x.source,x.destination,x.signal_sha256,x.bytes,x.chars,x.utf16_units),
                "signal_alias":alias("signal",x.source,x.destination,x.signal_sha256),**_route(x)}
    want={"schema":"hook-signal.evidence-public.v1","mode":"offline_fixture","simulated":True,
          "verdict":r.verdict,"receipt_status":r.receipt_status,"reason":r.reason,"capture_status":r.capture_status,
          "policy_status":r.policy_status,"policy_reason":r.policy_reason,"predicted_route_count":r.predicted_route_count,
          "observed_route_count":r.observed_route_count,"predicted_routes":[route(x) for x in r.predicted_routes],
          "observed_route":route(r.observed_route) if r.observed_route else None,
          "scope_alias":alias("scope",sel.binding_sha256),"capture_alias":alias("capture",sel.capture_sha256),
          "lifecycle_alias":alias("lifecycle",sel.lifecycle_sha256),
          "receipt_alias":alias("receipt",r.host_receipt.receipt_sha256) if r.host_receipt else None,
          "host_observed_fixture":r.host_observed_fixture,"all_predicted_routes_observed_fixture":r.all_predicted_routes_observed_fixture,
          **{k:getattr(r,k) for k in _FLAGS},"actual_delivery":"unknown","model_comprehension":"unknown",**{k:False for k in _NO_AUTH}}
    _ok(type(projected) is dict and _eq(projected,want),"public_evidence_projection_mismatch")

def _capture_public(p,matched,decl,e):
    b=decl["binding"]
    def only(k,allowed):return b[k] if b[k] in allowed else "unknown"
    profile="modeled_target" if b["provider"]=="claude_code" and b["harness_version"]==VERSION and b["protocol_profile"]==PROFILE else "unknown"
    out={"status":"binding_mismatch" if p.binding is not None and not matched else p.status,
         "capture_alias":e["capture_alias"] if matched else None,"event":only("event",("PostToolUse","PreToolUse","SessionStart","Stop")),
         "mode":only("mode",("sync","async")),"platform":only("platform",("linux","macos","windows")),"profile":profile,
         "process_state":None,"exit_code":None,"output_shape":None,"duration_ms":None,"stdout":None,"stderr":None}
    if matched:
        for n in ("stdout","stderr"):
            st=getattr(p,n)
            _ok(st is not None and _int(st.observed_bytes) and (st.total_bytes is None or _int(st.total_bytes)) and type(st.truncated) is bool,
                "stream_projection_invalid")
            out[n]={"observed_bytes":st.observed_bytes,"total_bytes":st.total_bytes,"truncated":st.truncated}
        _ok(type(p.process.state) is str and p.process.state in ("completed","timeout","launch_error","unknown","pending","cancelled") and
            (p.process.exit_code is None or _int(p.process.exit_code,0,255)),"process_projection_invalid")
        out["process_state"]=p.process.state;out["exit_code"]=p.process.exit_code
        if p.output is not None:
            _ok(type(p.output.shape) is str and p.output.shape in ("unavailable","capture_truncated","malformed","empty","plain","multiple","structured","event_mismatch","unsupported"),
                "output_projection_invalid")
            out["output_shape"]=p.output.shape
        t=p.timing
        if t.started_ms is not None and t.ended_ms is not None:
            _ok(_int(t.started_ms) and _int(t.ended_ms,t.started_ms),"timing_projection_invalid")
            out["duration_ms"]=t.ended_ms-t.started_ms
    return out

def diagnose(decl,raw,receipt=None,*,alias_key=None):
    from . import capture,lifecycle,policy,evidence
    check_bundle(decl,raw,receipt)
    if alias_key is None:alias_key=secrets.token_bytes(32)
    _ok(type(alias_key) is bytes and 32<=len(alias_key)<=64,"invalid_alias_key")
    p,matched,q=_model_direct(capture,policy,decl,raw)
    life,inventory_accepted=_replay_life(capture,lifecycle,decl,p,matched)
    witness,observed=_eligible_receipt(decl,receipt,life,q,p,matched,inventory_accepted)
    ledger=evidence.EvidenceLedger.from_selected(raw,expected_capture_sha256=decl["capture_sha256"],expected_binding=decl["binding"],
        lifecycle_events=decl["events"],lifecycle_created_ms=decl["created_ms"],expected_lifecycle_sha256=decl["lifecycle_sha256"],
        now_ms=decl["now_ms"],max_lifecycle_age_ms=decl["max_lifecycle_age_ms"],max_receipt_age_ms=decl["max_receipt_age_ms"])
    _ok(type(ledger) is evidence.EvidenceLedger,"invalid_evidence_ledger")
    record=None if receipt is None else ledger.record_host_receipt(receipt,expected_receipt_sha256=decl["host_receipt_sha256"],now_ms=decl["now_ms"])
    r=ledger.inspect(now_ms=decl["now_ms"])
    sel=_verify_result(evidence,ledger,r,record,p,matched,q,life,decl,receipt,witness,observed)
    report=ledger.public_report(now_ms=decl["now_ms"],alias_key=alias_key)
    _validate_public(report,r,sel,alias_key)
    if r.host_observed_fixture:status="OBSERVED_SYNTHETIC"
    elif inventory_accepted and r.current_completion and r.policy_status=="eligible_signal" and r.reason in ("host_slot_missing","host_receipt_missing"):status="PREDICTED_ONLY"
    elif inventory_accepted and r.current_completion and r.policy_status=="not_routed" and r.reason=="policy_not_eligible":status="NOT_ROUTED"
    elif inventory_accepted and (r.pending or r.deferred) and not r.session_closed and not r.late and r.reason=="deferred_lifecycle":status="PENDING"
    else:status="HOLD"
    return {"schema":_SCHEMA,"mode":"offline_fixture","status":status,"reason":r.reason,"authorized":False,"live_ready":False,
            "actual_host_observed":False,"model_comprehension":"UNKNOWN","capture":_capture_public(p,matched,decl,report),
            "protocol":{"status":q.status,"reason":q.reason,"routes":[_route(x) for x in q.routes]},
            "evidence":report}
