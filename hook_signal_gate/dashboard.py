"""Strict offline presentation of redacted Hook Signal fixture evidence.

No execution, host connection, signal forwarding, model call, raw output,
source authentication or action authorization. All aliases are per-view.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sys

SCHEMA="hook-signal.composed-public.v1"
EVIDENCE_SCHEMA="hook-signal.evidence-public.v1"
STATIC=Path(__file__).with_name("static")
MAX_BYTES=262_144
MAX_INT=2**53-1
MAX_STREAM=65_536
MAX_TOTAL_STREAM=16*1024*1024
MAX_SIGNAL=10_000
TOP_KEYS=frozenset({"schema","mode","status","reason","authorized","live_ready","actual_host_observed","model_comprehension","capture","protocol","evidence"})
CAPTURE_KEYS=frozenset({"status","capture_alias","event","mode","profile","platform","process_state","exit_code","output_shape","duration_ms","stdout","stderr"})
STREAM_KEYS=frozenset({"observed_bytes","total_bytes","truncated"})
PROTOCOL_KEYS=frozenset({"status","reason","routes"})
ROUTE_KEYS=frozenset({"source","destination","bytes","chars","utf16_units"})
E_ROUTE_KEYS=ROUTE_KEYS|{"route_alias","signal_alias"}
LIFECYCLE_FLAGS=("registered","started","ran","emitted","pending","deferred","late","truncated","session_closed","current_completion")
EVIDENCE_FLAGS=("host_authenticated","source_authenticated","action_authorized","enforcement_verified","live_ready")
EVIDENCE_ALIASES={"scope_alias":"scope","capture_alias":"capture","lifecycle_alias":"lifecycle","receipt_alias":"receipt"}
EVIDENCE_KEYS=frozenset({"schema","mode","simulated","verdict","receipt_status","reason","capture_status","policy_status","policy_reason",
 "predicted_route_count","observed_route_count","predicted_routes","observed_route","host_observed_fixture","all_predicted_routes_observed_fixture","actual_delivery","model_comprehension",
 *LIFECYCLE_FLAGS,*EVIDENCE_FLAGS,*EVIDENCE_ALIASES})
OVERALL=frozenset({"OBSERVED_SYNTHETIC","PREDICTED_ONLY","NOT_ROUTED","HOLD","PENDING"})
PROCESS_STATES=frozenset({"completed","timeout","launch_error","unknown","pending","cancelled"})
CAPTURE_STATES=frozenset({"valid","invalid","unsupported","binding_mismatch"})
E_CAPTURE_STATES=frozenset({"valid","invalid","unsupported","unknown"})
SHAPES=frozenset({"empty","plain","structured","malformed","multiple","event_mismatch","unsupported","capture_truncated","unavailable"})
EVENTS=frozenset({"PostToolUse","SessionStart","PreToolUse","Stop","unknown"})
MODES=frozenset({"sync","async","unknown"})
PROFILES=frozenset({"modeled_target","unknown"})
PLATFORMS=frozenset({"linux","macos","windows","unknown"})
POLICY_STATES=frozenset({"eligible_signal","not_routed","unknown"})
ROUTES={
 "stdout_additional_context":("model_context","Stdout additionalContext","Modeled model-context route"),
 "stdout_system_message":("user_warning","Stdout systemMessage","Modeled user-warning route"),
 "stderr_exit2":("model_feedback","Stderr (exit 2)","Modeled model-feedback route"),
}
POLICY_REASON_LABELS={
 "invalid_expected_binding":"The independently declared fixture binding is invalid.",
 "invalid_expected_capture_sha256":"The selected capture pin is invalid.",
 "capture_digest_mismatch":"The selected capture does not match its independent pin.",
 "capture_parser_unavailable":"The fixture parser is unavailable.",
 "capture_invalid":"The selected capture could not be validated.",
 "capture_unsupported":"The selected capture is outside the supported parser subset.",
 "capture_unknown":"A supported captured record is not established.",
 "binding_mismatch":"The selected fixture binding and capture disagree.",
 "profile_not_modeled":"The declared host/version profile is not modeled.",
 "event_not_modeled":"The declared event is outside this narrow modeled subset.",
 "async_not_modeled":"Asynchronous routing is not modeled for this fixture profile.",
 "process_not_completed":"A completed process observation is not established.",
 "timing_unknown":"The required capture timing is unknown.",
 "deadline_exceeded":"The captured completion is outside the modeled deadline.",
 "capture_incomplete":"Output capture is incomplete or truncated.",
 "output_unavailable":"The required output observation is unavailable.",
 "malformed_output":"The captured output has an invalid structured shape.",
 "multiple_output":"Multiple output structures are not eligible in this subset.",
 "event_mismatch":"The structured output event does not match the declared event.",
 "unsupported_output":"This output shape is outside the supported subset.",
 "unsupported_control_fields":"Control fields are not part of the informational routing model.",
 "signal_limit_or_invalid":"The decoded signal is invalid or exceeds the declared limit.",
 "exit_not_modeled":"This process exit code is not modeled.",
 "mixed_exit2_output":"Mixed stdout and exit-2 feedback is not modeled.",
 "no_modeled_signal":"No eligible informational signal was modeled.",
 "exit0_stderr_not_routed":"Exit-0 stderr is not a modeled PostToolUse delivery route.",
 "exit0_plain_stdout_not_routed":"Plain exit-0 stdout is not a modeled PostToolUse context route.",
 "exit2_no_nonblank_stderr":"No nonblank modeled exit-2 stderr signal is present.",
 "posttooluse_exit0_json_routes":"The declared synchronous profile predicts eligible informational JSON routes only.",
 "posttooluse_exit2_feedback":"The declared synchronous profile predicts eligible exit-2 feedback only.",
}
ELIGIBLE_REASONS={"posttooluse_exit0_json_routes","posttooluse_exit2_feedback"}
NOT_ROUTED_REASONS={"no_modeled_signal","exit0_stderr_not_routed","exit0_plain_stdout_not_routed","exit2_no_nonblank_stderr"}
RECEIPT_REASON_LABELS={
 "current_fixture_host_receipt":"One exact current independent synthetic host receipt matches a predicted route.",
 "host_receipt_missing":"No independently selected matching synthetic host receipt was recorded. Loss is not proven.",
 "host_slot_missing":"No matching synthetic host observation slot was recorded. Actual delivery is unknown.",
 "capture_pin_mismatch":"The independently selected capture pin does not match.",
 "capture_binding_mismatch":"The selected capture binding is foreign to this attempt.",
 "lifecycle_pin_mismatch":"The selected lifecycle pin does not match.",
 "lifecycle_binding_mismatch":"The lifecycle belongs to a different selected scope.",
 "lifecycle_capture_mismatch":"The lifecycle does not bind to the selected capture.",
 "receipt_binding_mismatch":"The synthetic receipt belongs to a different binding.",
 "receipt_route_mismatch":"The synthetic receipt route does not match a predicted route.",
 "receipt_pin_missing":"An independent receipt pin was not supplied.",
 "receipt_pin_mismatch":"The independent receipt pin does not match.",
 "receipt_invalid":"The selected host receipt is malformed or unsupported.",
 "receipt_not_distinct":"The receipt is not a distinct independent fixture observation.",
 "receipt_replayed":"A synthetic receipt was replayed. No current delivery evidence is accepted.",
 "receipt_slot_mismatch":"The synthetic receipt does not match the exact ordered observation slot.",
 "session_closed":"The selected fixture session is closed. No current delivery is established.",
 "late_lifecycle":"A late lifecycle observation cannot establish current delivery.",
 "receipt_stale":"The synthetic host receipt is older than the selected fixture freshness bound.",
 "lifecycle_stale":"The selected lifecycle completion is stale.",
 "clock_regression":"The fixture observation clock moved backward.",
 "capture_ineligible":"The selected capture is not eligible for the receipt check.",
 "policy_not_eligible":"The declared routing policy predicts no eligible signal.",
 "lifecycle_incomplete":"The required lifecycle completion evidence is incomplete.",
 "capture_truncated":"The recorded output was truncated. Complete output and delivery cannot be inferred.",
 "deferred_lifecycle":"The selected fixture lifecycle remains pending or deferred.",
 "lifecycle_invalid":"The selected lifecycle evidence could not be validated.",
 "policy_invalid":"The policy result could not be validated.",
 "capture_invalid":"The selected capture could not be validated.",
}
REASON_STATUS={
 "current_fixture_host_receipt":"observed_fixture","host_receipt_missing":"missing","host_slot_missing":"missing",
 "capture_pin_mismatch":"foreign","capture_binding_mismatch":"foreign","lifecycle_pin_mismatch":"foreign",
 "lifecycle_binding_mismatch":"foreign","lifecycle_capture_mismatch":"foreign","receipt_binding_mismatch":"foreign","receipt_route_mismatch":"foreign",
 "receipt_pin_missing":"invalid","receipt_pin_mismatch":"invalid","receipt_invalid":"invalid","receipt_not_distinct":"invalid",
 "receipt_replayed":"replayed","receipt_slot_mismatch":"late","session_closed":"late","late_lifecycle":"late",
 "receipt_stale":"stale","lifecycle_stale":"stale","clock_regression":"stale",
 "capture_ineligible":"ineligible","policy_not_eligible":"ineligible","lifecycle_incomplete":"ineligible",
 "capture_truncated":"ineligible","deferred_lifecycle":"ineligible","lifecycle_invalid":"unknown","policy_invalid":"unknown","capture_invalid":"unknown",
}
class ReportError(ValueError):pass

def _require(ok,code):
 if not ok:raise ReportError(code)

def _keys(value,keys):
 _require(type(value) is dict and set(value)==keys,"invalid_object_keys")

def _choice(value,choices):
 return type(value) is str and value in choices

def _int(value,lo=0,hi=MAX_INT):
 return type(value) is int and lo<=value<=hi

def _optional_int(value,lo=0,hi=MAX_INT):
 return value is None or _int(value,lo,hi)

def _alias_ok(value,domain,nullable=False):
 return value is None and nullable or type(value) is str and re.fullmatch("hs-"+re.escape(domain)+r"-[a-f0-9]{64}",value) is not None

def _view_key(key):
 if key is None:return secrets.token_bytes(32)
 _require(type(key) is bytes and 32<=len(key)<=64,"invalid_alias_key");return key

def _alias(key,domain,raw,seen):
 if raw is None:return None
 d=hmac.new(key,("hook-signal-view-v1\0"+domain+"\0"+raw).encode(),hashlib.sha256).hexdigest()[:20]
 a=domain.upper()+"-"+d
 _require(a not in seen or seen[a]==(domain,raw),"opaque_alias_collision")
 seen[a]=(domain,raw);return a

def _stream(value):
 _keys(value,STREAM_KEYS)
 obs,total,truncated=(value[k] for k in ("observed_bytes","total_bytes","truncated"))
 _require(_int(obs,0,MAX_STREAM) and _optional_int(total,0,MAX_TOTAL_STREAM) and type(truncated) is bool,"invalid_stream_counts")
 _require((total is None or total>obs) if truncated else total==obs,"stream_count_contradiction")
 return dict(value)

def _capture(c):
 _keys(c,CAPTURE_KEYS)
 _require(_choice(c["status"],CAPTURE_STATES) and _alias_ok(c["capture_alias"],"capture",True)
  and _choice(c["event"],EVENTS) and _choice(c["mode"],MODES) and _choice(c["profile"],PROFILES)
  and _choice(c["platform"],PLATFORMS),"invalid_capture_declaration")
 if c["status"] in {"valid","unsupported"}:
  _require(c["capture_alias"] is not None and _choice(c["process_state"],PROCESS_STATES) and (_choice(c["output_shape"],SHAPES) if c["status"]=="valid" else c["output_shape"] is None)
           and _optional_int(c["duration_ms"]) and _optional_int(c["exit_code"],0,255),"invalid_capture_observation")
  _require((c["process_state"]=="completed")== (c["exit_code"] is not None),"invalid_exit_observation")
  if c["process_state"]=="completed":_require(c["duration_ms"] is not None,"missing_completion_duration")
  stdout,stderr=_stream(c["stdout"]),_stream(c["stderr"])
  if c["status"]=="valid":
   if c["process_state"]=="completed":_require((stdout["truncated"] or stderr["truncated"])==(c["output_shape"]=="capture_truncated") and c["output_shape"]!="unavailable","capture_truncation_contradiction")
   else:_require(c["output_shape"]=="unavailable","unfinished_capture_shape")
   if c["output_shape"] in {"structured","plain","malformed","multiple","event_mismatch","unsupported"}:_require(stdout["observed_bytes"]>0,"nonempty_stdout_shape_required")
  if c["process_state"] in {"timeout","cancelled"}:_require(c["duration_ms"] is not None,"missing_terminal_duration")
  if c["process_state"] in {"pending","launch_error"}:_require(c["duration_ms"] is None,"invalid_unfinished_duration")
 else:
  _require(c["capture_alias"] is None and all(c[k] is None for k in ("process_state","exit_code","output_shape","duration_ms","stdout","stderr")),"unbound_capture_observations")
 return c

def _route(r,evidence=False):
 _keys(r,E_ROUTE_KEYS if evidence else ROUTE_KEYS)
 s,d,b,c,u=(r[k] for k in ("source","destination","bytes","chars","utf16_units"))
 _require(_choice(s,ROUTES) and d==ROUTES[s][0] and _int(b,1,MAX_SIGNAL),"invalid_route")
 # This informational protocol produces exact UTF-8 lengths, not byte content.
 _require(_int(c,1,MAX_SIGNAL) and _int(u,c,min(2*c,b,MAX_SIGNAL)) and c+3*(u-c)<=b<=3*c+(u-c),"invalid_signal_counts")
 if evidence:_require(_alias_ok(r["route_alias"],"route") and _alias_ok(r["signal_alias"],"signal"),"invalid_route_alias")
 return r

def _policy_status(status,reason,routes,evidence=False):
 _require(_choice(status,POLICY_STATES) and _choice(reason,POLICY_REASON_LABELS),"invalid_policy_reason")
 expect="eligible_signal" if reason in ELIGIBLE_REASONS else "not_routed" if reason in NOT_ROUTED_REASONS else "unknown"
 _require(status==expect and type(routes) is list and len(routes)<=2,"policy_route_contradiction")
 out=[_route(x,evidence) for x in routes]
 _require(len({r["source"] for r in out})==len(out),"duplicate_route")
 if status=="eligible_signal":
  _require(bool(out),"missing_predicted_route")
  sources={r["source"] for r in out}
  _require(sources=={"stderr_exit2"} if reason=="posttooluse_exit2_feedback" else sources<={"stdout_additional_context","stdout_system_message"},"wrong_predicted_route")
 else:_require(not out,"unmodeled_route")
 if evidence:
  _require(len({r["route_alias"] for r in out})==len(out) and len({r["signal_alias"] for r in out})==len(out),"duplicate_route_alias")
 return out

def _route_payload(r):
 return {k:r[k] for k in ROUTE_KEYS}

def _evidence(e):
 _keys(e,EVIDENCE_KEYS)
 _require(e["schema"]==EVIDENCE_SCHEMA and e["mode"]=="offline_fixture" and e["simulated"] is True
  and all(e[f] is False for f in EVIDENCE_FLAGS) and e["actual_delivery"]=="unknown" and e["model_comprehension"]=="unknown","invalid_evidence_mode")
 _require(_choice(e["capture_status"],E_CAPTURE_STATES) and _choice(e["reason"],REASON_STATUS)
  and e["receipt_status"]==REASON_STATUS[e["reason"]] and _choice(e["verdict"],{"PASS","HOLD"}),"invalid_receipt_reason")
 for k,d in EVIDENCE_ALIASES.items():_require(_alias_ok(e[k],d,k=="receipt_alias"),"invalid_evidence_alias")
 _require(all(type(e[k]) is bool for k in (*LIFECYCLE_FLAGS,"host_observed_fixture","all_predicted_routes_observed_fixture")),"invalid_lifecycle_flags")
 _require(not e["started"] or e["registered"],"unregistered_start")
 _require(not e["ran"] or e["started"],"unbound_run")
 _require(not e["emitted"] or e["ran"],"unbound_emission")
 _require(not e["pending"] or e["registered"],"unregistered_pending")
 _require(not e["deferred"] or e["registered"] and e["started"] and e["pending"],"unbound_deferred")
 for reason,flag in (("session_closed","session_closed"),("late_lifecycle","late"),("capture_truncated","truncated")):
  if e["reason"]==reason:_require(e[flag] and not e["current_completion"],"lifecycle_reason_contradiction")
 if e["reason"]=="deferred_lifecycle":_require(e["pending"] or e["deferred"],"deferred_reason_contradiction")
 if e["current_completion"]:
  _require(e["registered"] and e["started"] and e["ran"] and not any(e[k] for k in ("pending","deferred","late","truncated","session_closed")),"ineligible_current_completion")
 routes=_policy_status(e["policy_status"],e["policy_reason"],e["predicted_routes"],evidence=True)
 observed=e["observed_route"]
 _require(_int(e["predicted_route_count"],0,2) and len(routes)==e["predicted_route_count"]
  and _int(e["observed_route_count"],0,1),"invalid_route_count")
 if observed is not None:
  _route(observed,True);_require(observed in routes,"unbound_observed_route")
 pass_=e["verdict"]=="PASS"
 _require(pass_==(e["reason"]=="current_fixture_host_receipt")==e["host_observed_fixture"]==(observed is not None)==(e["receipt_alias"] is not None)
  and e["observed_route_count"]==(1 if pass_ else 0)
  and e["all_predicted_routes_observed_fixture"]==(pass_ and len(routes)==1),"receipt_observation_contradiction")
 if pass_:
  _require(e["capture_status"]=="valid" and e["policy_status"]=="eligible_signal" and e["current_completion"] and e["emitted"],"ineligible_current_receipt")
 return routes

def _recorded_bool(b):
 return "Recorded" if b else "Not established"

def _unknown(value,unit=""):
 return "Unknown" if value is None else str(value)+(" "+unit if unit else "")

def _route_view(r,key,seen):
 _,source,dest=ROUTES[r["source"]]
 out={"source_label":source,"destination_label":dest,"bytes":r["bytes"],"chars":r["chars"],"utf16_units":r["utf16_units"]}
 if "route_alias" in r:
  out.update(route_alias=_alias(key,"rte",r["route_alias"],seen),signal_alias=_alias(key,"sig",r["signal_alias"],seen))
 return out

def _route_rows(routes):
 rows=[]
 for n,r in enumerate(routes,1):
  _,source,dest=ROUTES[r["source"]]
  rows.append(["Predicted route "+str(n),source+" → "+dest])
  rows.append(["Decoded signal size",str(r["bytes"])+" B · "+str(r["chars"])+" characters · "+str(r["utf16_units"])+" UTF-16 units"])
 return rows

def _stage(stage_id,label,status,tone,note,rows,attention=True):
 return {"id":stage_id,"label":label,"status":status,"tone":tone,"note":note,"rows":rows,"attention":attention}

def normalize_public_report(report,*,alias_key=None):
 _keys(report,TOP_KEYS)
 _require(report["schema"]==SCHEMA and report["mode"]=="offline_fixture" and report["authorized"] is False and report["live_ready"] is False
          and report["actual_host_observed"] is False and report["model_comprehension"]=="UNKNOWN" and _choice(report["status"],OVERALL),"invalid_report_mode")
 c=_capture(report["capture"]);p=report["protocol"];e=report["evidence"];_keys(p,PROTOCOL_KEYS)
 predicted=_policy_status(p["status"],p["reason"],p["routes"]);receipt_routes=_evidence(e)
 _require(report["reason"]==e["reason"],"overall_reason_mismatch")
 _require(c["capture_alias"] is None or c["capture_alias"]==e["capture_alias"],"capture_scope_mismatch")
 # The direct protocol and evidence prediction are independently bound by
 # the composition. Non-bound data is never promoted to a receipt claim.
 matching_prediction=(p["status"]==e["policy_status"] and p["reason"]==e["policy_reason"]
    and predicted==[_route_payload(r) for r in receipt_routes])
 # A registration-only pending record is possible before a child starts;
 # a started pending/deferred record belongs to the async profile only.
 if e["pending"] and e["started"] or e["deferred"]:
  _require(c["mode"]=="async","pending_mode_contradiction")
 if e["ran"] or e["emitted"]:
  _require(c["status"] in {"valid","unsupported"} and c["process_state"]=="completed"
   and e["emitted"]==bool(c["stdout"]["observed_bytes"] or c["stderr"]["observed_bytes"]),"unbound_run_or_emission")
 # A fresh lifecycle completion must agree with the selected bound capture
 # even when a separate host receipt holds the overall report.
 if e["current_completion"]:
  _require(c["status"]=="valid" and e["capture_status"]=="valid" and c["process_state"]=="completed"
   and not c["stdout"]["truncated"] and not c["stderr"]["truncated"] and e["emitted"]==bool(c["stdout"]["observed_bytes"] or c["stderr"]["observed_bytes"]),"current_capture_contradiction")
  _require(matching_prediction,"current_prediction_contradiction")
 # Both an eligible modeled route and an affirmative no-route prediction
 # require this same declared narrow profile and completed capture.
 if p["status"] in {"eligible_signal","not_routed"}:
  _require(c["status"]=="valid" and c["profile"]=="modeled_target" and c["event"]=="PostToolUse" and c["mode"]=="sync" and c["platform"]!="unknown" and c["process_state"]=="completed"
   and not c["stdout"]["truncated"] and not c["stderr"]["truncated"],"ineligible_direct_prediction")
 if p["status"]=="not_routed":
  why=p["reason"];shape=c["output_shape"];exit_code=c["exit_code"]
  if why=="exit2_no_nonblank_stderr":_require(exit_code==2 and shape=="empty","invalid_no_route_capture")
  elif why=="exit0_stderr_not_routed":_require(exit_code==0 and shape=="empty" and c["stderr"]["observed_bytes"]>0,"invalid_no_route_capture")
  elif why=="exit0_plain_stdout_not_routed":_require(exit_code==0 and shape=="plain" and c["stdout"]["observed_bytes"]>0,"invalid_no_route_capture")
  else:_require(exit_code==0 and (shape=="structured" or shape=="empty" and c["stderr"]["observed_bytes"]==0),"invalid_no_route_capture")
 if p["status"]=="eligible_signal":
  if p["reason"]=="posttooluse_exit0_json_routes":
   _require(c["exit_code"]==0 and c["output_shape"]=="structured" and sum(x["bytes"] for x in predicted)<=c["stdout"]["observed_bytes"],"invalid_stdout_prediction")
  else:
   _require(c["exit_code"]==2 and c["output_shape"]=="empty" and predicted[0]["bytes"]==c["stderr"]["observed_bytes"],"invalid_stderr_prediction")
 if e["verdict"]=="PASS" and e["host_observed_fixture"]:expected="OBSERVED_SYNTHETIC"
 elif e["verdict"]=="HOLD" and e["reason"] in {"host_slot_missing","host_receipt_missing"} and e["current_completion"] and e["policy_status"]=="eligible_signal":expected="PREDICTED_ONLY"
 elif e["verdict"]=="HOLD" and e["reason"]=="policy_not_eligible" and e["current_completion"] and p["status"]=="not_routed":expected="NOT_ROUTED"
 elif e["reason"]=="deferred_lifecycle" and (e["pending"] or e["deferred"]) and not e["session_closed"] and not e["late"]:expected="PENDING"
 else:expected="HOLD"
 _require(report["status"]==expected,"overall_status_mismatch")
 if expected in {"OBSERVED_SYNTHETIC","PREDICTED_ONLY","NOT_ROUTED"}:
  _require(matching_prediction and c["status"]=="valid" and e["capture_status"]=="valid" and c["process_state"]=="completed"
   and not c["stdout"]["truncated"] and not c["stderr"]["truncated"] and e["emitted"]==bool(c["stdout"]["observed_bytes"] or c["stderr"]["observed_bytes"]),"composed_prediction_mismatch")
 key=_view_key(alias_key);seen={}
 # Public aliases are scoped and never embedded verbatim.
 scope=_alias(key,"scp",e["scope_alias"],seen);capture_alias=_alias(key,"cap",c["capture_alias"],seen)
 lifecycle=_alias(key,"lif",e["lifecycle_alias"],seen);receipt_alias=_alias(key,"rec",e["receipt_alias"],seen)
 protocol_views=[_route_view(x,key,seen) for x in predicted]
 evidence_views=[_route_view(x,key,seen) for x in receipt_routes]
 observed=None if e["observed_route"] is None else _route_view(e["observed_route"],key,seen)
 overall_reason=RECEIPT_REASON_LABELS[e["reason"]]
 route_rows=_route_rows(predicted)
 receipt_rows=[["Receipt status",e["receipt_status"].replace("_"," ")],["Predicted route count",str(e["predicted_route_count"])],
  ["Observed synthetic routes",str(e["observed_route_count"])],["Receipt alias",receipt_alias or "Unknown"]]
 if observed is not None:
  receipt_rows.extend([["Observed route",observed["source_label"]+" → "+observed["destination_label"]],
   ["Observed signal size",str(observed["bytes"])+" B · "+str(observed["chars"])+" characters · "+str(observed["utf16_units"])+" UTF-16 units"],
   ["All predicted routes observed","Yes (synthetic fixture)" if e["all_predicted_routes_observed_fixture"] else "No — only the selected route is observed"]])
 else:receipt_rows.append(["Actual delivery","Unknown — absence of receipt does not prove loss"])
 capture_rows=[["Capture state",c["status"].replace("_"," ")],["Selected capture alias",capture_alias or "Unknown"],["Output shape",c["output_shape"] or "Unknown"]]
 for stream in ("stdout","stderr"):
  x=c[stream];capture_rows.extend([[stream+" captured bytes",_unknown(None if x is None else x["observed_bytes"],"B")],
     [stream+" total bytes",_unknown(None if x is None else x["total_bytes"],"B")],
     [stream+" truncated","Unknown" if x is None else "Yes" if x["truncated"] else "No"]])
 stages=[_stage("registration","Registered",_recorded_bool(e["registered"]),"good" if e["registered"] else "unknown",
   "Selected synthetic registration observation recorded." if e["registered"] else "No registration witness is established. This is not evidence that an installed hook is absent.",
   [["Registration witness",_recorded_bool(e["registered"])],["Scope alias",scope],["Lifecycle alias",lifecycle]],not e["registered"])]
 if e["late"]:run_status,run_tone,run_note="Late observation","warn","A late lifecycle observation does not establish current completion."
 elif e["deferred"] or e["pending"]:run_status,run_tone,run_note=("Deferred" if e["deferred"] else "Pending"),"warn","The selected fixture lifecycle remains pending or deferred."
 elif e["current_completion"]:run_status,run_tone,run_note="Completed","good","A current completed lifecycle observation is recorded. This alone does not establish delivery."
 elif e["ran"]:run_status,run_tone,run_note="Recorded, not current","warn","Execution observation exists, but current completion is not established."
 elif e["started"]:run_status,run_tone,run_note="Start only","warn","A start witness is recorded; completion is not established."
 else:run_status,run_tone,run_note="Not established","unknown","The selected lifecycle does not establish an execution observation."
 stages.append(_stage("execution","Ran / completed",run_status,run_tone,run_note,
  [["Start witness",_recorded_bool(e["started"])],["Run witness",_recorded_bool(e["ran"])],["Current completion","Yes" if e["current_completion"] else "No established current completion"],["Captured process",c["process_state"] or "Unknown"],["Exit code",_unknown(c["exit_code"])],["Duration",_unknown(c["duration_ms"],"ms")],["Session closed","Recorded" if e["session_closed"] else "Not established"]],run_tone!="good"))
 if e["truncated"] or any(c[s] is not None and c[s]["truncated"] for s in ("stdout","stderr")):emit_status,emit_tone,emit_note="Truncated","warn","The capture is truncated; uncaptured bytes and delivery cannot be inferred."
 elif e["emitted"]:emit_status,emit_tone,emit_note="Bytes captured",("good" if e["current_completion"] else "warn"),"Selected lifecycle contains observed output bytes, not a host receipt."
 elif e["current_completion"] and c["stdout"] is not None and c["stderr"] is not None and c["stdout"]["observed_bytes"]==c["stderr"]["observed_bytes"]==0:emit_status,emit_tone,emit_note="No captured bytes","unknown","The completed selected fixture capture has zero observed stream bytes."
 else:emit_status,emit_tone,emit_note="Not established","unknown","The selected lifecycle does not establish emitted bytes."
 stages.append(_stage("emission","Emitted output",emit_status,emit_tone,emit_note,capture_rows,emit_tone!="good"))
 route_status={"eligible_signal":"Modeled route","not_routed":"No modeled route","unknown":"Unknown"}[p["status"]]
 route_tone="prediction" if p["status"]=="eligible_signal" else "unknown"
 route_note=POLICY_REASON_LABELS[p["reason"]]+" This is a prediction, never observed host delivery."
 stages.append(_stage("prediction","Predicted routing",route_status,route_tone,route_note,[["Policy state",p["status"].replace("_"," ")],["Predicted routes",str(len(predicted))],*route_rows],True))
 rt=e["receipt_status"];receipt_tone="good" if rt=="observed_fixture" else "bad" if rt in {"invalid","foreign","replayed"} else "warn" if rt in {"missing","stale","late","ineligible"} else "unknown"
 receipt_status="Observed fixture" if rt=="observed_fixture" else rt.replace("_"," ").capitalize()
 stages.append(_stage("receipt","Observed host receipt",receipt_status,receipt_tone,overall_reason,receipt_rows,rt!="observed_fixture"))
 stages.append(_stage("comprehension","Model comprehension","Unknown","unknown","No model was connected or inspected. A synthetic host receipt cannot establish comprehension or action.",[["Comprehension","Unknown"],["Actual host observed","No"],["Actual action authorization","None"]],True))
 return {"schema":SCHEMA,"mode":"offline_fixture","status":expected,"reason_label":overall_reason,
  "authorized":False,"live_ready":False,"actual_host_observed":False,"model_comprehension":"UNKNOWN",
  "identity_mode":"opaque_per_view","stages":stages,
  "summary_rows":[["Declared event",c["event"]],["Predicted direct routes",str(len(predicted))],["Observed synthetic route count",str(e["observed_route_count"])]],
  "route_rows":[["Policy state",p["status"].replace("_"," ")],["Reason",POLICY_REASON_LABELS[p["reason"]]],*route_rows],
  "receipt_rows":receipt_rows,"scope_rows":[["Scope alias",scope],["Capture alias",capture_alias or "Unknown"],["Lifecycle alias",lifecycle],
    ["Declared profile","Claude Code 2.1.358 — docs subset v1" if c["profile"]=="modeled_target" else "Unknown / outside modeled profile"],
    ["Declared event",c["event"]],["Declared run mode",c["mode"]],["Declared platform",c["platform"]]],
  "capture_counts":{k:None if c[k] is None else dict(c[k]) for k in ("stdout","stderr")},
  "predicted_routes":protocol_views,"evidence_predicted_routes":evidence_views,"observed_route":observed}

def _model_json(value):
 return json.dumps(value,ensure_ascii=True,separators=(",",":")).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")

def render_signal_report(report,*,alias_key=None):
 model=normalize_public_report(report,alias_key=alias_key)
 html=(STATIC/"signal.html").read_text(encoding="utf-8");css=(STATIC/"signal.css").read_text(encoding="utf-8");script=(STATIC/"signal.js").read_text(encoding="utf-8")
 digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
 return html.replace("{{CSS}}",css).replace("{{HASH}}",digest).replace("{{MODEL}}",_model_json(model)).replace("{{SCRIPT}}",script)

def _unique(pairs):
 r={}
 for k,v in pairs:_require(k not in r,"duplicate_json_key");r[k]=v
 return r

def _bad_constant(_):raise ReportError("invalid_json_constant")

def main(argv=None):
 p=argparse.ArgumentParser(description="Render redacted offline hook signal fixture report")
 p.add_argument("--report",type=Path,required=True);p.add_argument("--output",type=Path,required=True);args=p.parse_args(argv)
 try:
  with args.report.open("rb") as f:raw=f.read(MAX_BYTES+1)
  _require(len(raw)<=MAX_BYTES,"report_too_large")
  report=json.loads(raw,object_pairs_hook=_unique,parse_constant=_bad_constant)
  html=render_signal_report(report)
  with args.output.open("x",encoding="utf-8") as w:w.write(html)
 except (OSError,ValueError,TypeError,OverflowError,RecursionError):
  print("HOOK_SIGNAL_REPORT_UNAVAILABLE",file=sys.stderr);return 2
 print("OFFLINE_HOOK_SIGNAL_REPORT_CREATED");return 0

if __name__=="__main__":raise SystemExit(main())
