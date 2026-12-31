"""Strict bounded SHA-pinned local synthetic selection. No hook execution."""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import stat
from .fixtures import SCENARIOS,binding_for,capture_for,sha,canonical_json,SIGNAL

MAX_SELECTION_BYTES=256*1024
MAX_CAPTURE_BYTES=2*1024*1024  # selection ceiling; parser has narrower own caps
MAX_RECEIPT_BYTES=32*1024
MAX_EVENTS=32
_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
_BINDING_KEYS={"provider","harness_version","protocol_profile","platform","config_sha256","artifact_sha256","input_sha256",
               "session_id","event_id","lifecycle_id","hook_id","invocation_id","event","mode","on_failure","seq"}
_SELECTION_KEYS={"schema","simulated","binding","capture_sha256","created_ms","now_ms","max_lifecycle_age_ms","max_receipt_age_ms","events","lifecycle_sha256","host_receipt_sha256"}
_EVENT_KEYS={"binding","sequence","observed_at_ms","kind","capture_sha256"}
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_MAXTIME=(1<<53)-1

class SelectionError(ValueError):
    """Fixed reason only, no raw capture, host ID or path."""
def _reject(reason):raise SelectionError(reason)
def _digest(x):return type(x) is str and _SHA.fullmatch(x) is not None
def _id(x):return type(x) is str and _ID.fullmatch(x) is not None
def _int(x,lo=0,hi=_MAXTIME):return type(x) is int and lo<=x<=hi

def _binding(x):
    # Exact shape + types only; unsupported version/event/profile must remain
    # visible to the reviewed components, never "normalized" into supported.
    if type(x) is not dict or set(x)!=_BINDING_KEYS:_reject("invalid_selected_binding")
    if any(not _digest(x[k]) for k in ("config_sha256","artifact_sha256","input_sha256")):_reject("invalid_selected_binding")
    if any(not _id(x[k]) for k in _BINDING_KEYS-{"config_sha256","artifact_sha256","input_sha256","seq"}):_reject("invalid_selected_binding")
    if not _int(x["seq"],1,1_000_000):_reject("invalid_selected_binding")
    return x

def strict_json(data,max_bytes=MAX_SELECTION_BYTES):
    if type(data) is not bytes or len(data)>max_bytes:_reject("selected_json_size_limit")
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:_reject("duplicate_selected_json_key")
            d[k]=v
        return d
    def integer(raw):
        if len(raw)>20:_reject("invalid_selected_integer")
        return int(raw)
    def invalid(_):_reject("invalid_selected_number")
    try:
        # These declaration and receipt records need only integers.
        value=json.loads(data.decode("utf8",errors="strict"),object_pairs_hook=pairs,parse_int=integer,
                         parse_float=invalid,parse_constant=invalid)
    except (UnicodeError,ValueError,RecursionError,OverflowError):_reject("invalid_selected_json")
    if type(value) is not dict:_reject("invalid_selected_json")
    return value

def read_regular(path,limit):
    p=Path(path)
    try:
        if p.is_symlink():_reject("linked_selected_file")
        fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as source:
            m=os.fstat(source.fileno())
            if not stat.S_ISREG(m.st_mode) or m.st_size>limit:_reject("selected_file_limit")
            data=source.read(limit+1)
    except OSError:_reject("selected_file_unavailable")
    if len(data)>limit:_reject("selected_file_limit")
    return data

def declaration_valid(x):
    if type(x) is not dict or set(x)!=_SELECTION_KEYS or x["schema"]!="hook-signal.selection.v1" or x["simulated"] is not True:_reject("invalid_selection_shape")
    _binding(x["binding"])
    if not _digest(x["capture_sha256"]) or not _digest(x["lifecycle_sha256"]) or not (x["host_receipt_sha256"] is None or _digest(x["host_receipt_sha256"])):_reject("invalid_selection_digest")
    if not all(_int(x[k]) for k in ("created_ms","now_ms")) or not 0<=x["created_ms"]<=x["now_ms"]:_reject("invalid_selection_clock")
    if not _int(x["max_lifecycle_age_ms"],1,300000) or not _int(x["max_receipt_age_ms"],1,60*60*1000):_reject("invalid_selection_limits")
    events=x["events"]
    if type(events) is not list or len(events)>MAX_EVENTS:_reject("invalid_event_inventory")
    for row in events:
        if type(row) is not dict or set(row)!=_EVENT_KEYS:_reject("invalid_event_record")
        _binding(row["binding"])
        if not _int(row["sequence"],1,1_000_000) or not _int(row["observed_at_ms"]) or not _id(row["kind"]):_reject("invalid_event_record")
        if row["capture_sha256"] is not None and not _digest(row["capture_sha256"]):_reject("invalid_event_record")
    if lifecycle_sha(x)!=x["lifecycle_sha256"]:_reject("selected_lifecycle_digest_mismatch")
    return x

def check_bundle(declaration,capture,receipt):
    declaration_valid(declaration)
    if type(capture) is not bytes or len(capture)>MAX_CAPTURE_BYTES or sha(capture)!=declaration["capture_sha256"]:_reject("selected_capture_digest_mismatch")
    expected=declaration["host_receipt_sha256"]
    if expected is None:
        if receipt is not None:_reject("unexpected_host_receipt")
    elif type(receipt) is not bytes or len(receipt)>MAX_RECEIPT_BYTES or sha(receipt)!=expected:_reject("selected_host_receipt_digest_mismatch")
    return declaration,capture,receipt

def load_bundle(selection_path,selection_sha256,capture_path,receipt_path=None):
    if not _digest(selection_sha256):_reject("invalid_selection_digest")
    data=read_regular(selection_path,MAX_SELECTION_BYTES)
    if sha(data)!=selection_sha256:_reject("selected_declaration_digest_mismatch")
    decl=declaration_valid(strict_json(data))
    capture=read_regular(capture_path,MAX_CAPTURE_BYTES)
    receipt=None if receipt_path is None else read_regular(receipt_path,MAX_RECEIPT_BYTES)
    return check_bundle(decl,capture,receipt)

def lifecycle_sha(decl):
    """Independent exact lifetime inventory digest, never a host receipt."""
    b=decl["binding"]
    rows=[]
    for row in decl["events"]:
        # All records explicitly bind scope; reject foreign rows rather than
        # hide their mismatching scope in the canonical shared-scope digest.
        if canonical_json(row["binding"])!=canonical_json(b):_reject("foreign_lifecycle_record")
        rows.append({k:row[k] for k in ("sequence","observed_at_ms","kind","capture_sha256")})
    return sha(canonical_json({"schema":"hook-signal.lifecycle-inventory.v1","binding":b,
                                "created_ms":decl["created_ms"],"max_age_ms":decl["max_lifecycle_age_ms"],
                                "limits":{"max_events":64,"max_capture_bytes":2097152,"max_span_ms":300000},"events":rows}))

def fixture_bundle(scenario):
    b=binding_for(scenario);capture=capture_for(scenario);capsha=sha(capture)
    events=[]
    def new(kind,time,capture_sha256=None,seq=None,binding=None):
        events.append({"binding":dict(b if binding is None else binding),"sequence":len(events)+1 if seq is None else seq,
                       "observed_at_ms":time,"kind":kind,"capture_sha256":capture_sha256})
    new("registered",900)
    if scenario!="registered-only" and scenario!="launch-error":new("started",1000)
    if scenario=="registered-only":pass
    elif scenario=="launch-error":new("launch_error",1000,capsha)
    elif scenario=="timeout":new("timeout",2000,capsha)
    elif scenario=="async-pending":new("pending",1050,capsha)
    elif scenario=="async-late":
        new("session_closed",1200);new("completed",1800,capsha)
    elif scenario=="missing-event":
        new("completed",1100,capsha,seq=4)
    elif scenario=="duplicate-event":
        # Identical record sequence duplicate, then completion. Even if an
        # append is idempotent, this selected inventory must not claim a
        # unique uninterrupted lifecycle without explicit interpretation.
        events.append(dict(events[-1]));new("completed",1100,capsha,seq=3)
    else:new("completed",1100,capsha)
    if scenario in ("observed-synthetic","foreign-receipt","stale-receipt","missing-receipt"):
        new("host_observation_slot",1150)
    now=2100 if scenario=="timeout" else 1900 if scenario=="async-late" else 1060 if scenario=="async-pending" else 10000 if scenario=="stale-event" else 1500 if scenario=="stale-receipt" else 1200
    decl={"schema":"hook-signal.selection.v1","simulated":True,"binding":dict(b),"capture_sha256":capsha,
          "created_ms":900,"now_ms":now,"max_lifecycle_age_ms":5000,"max_receipt_age_ms":200,
          "events":events,"host_receipt_sha256":None}
    decl["lifecycle_sha256"]=lifecycle_sha(decl)
    witness=None
    if scenario in ("observed-synthetic","foreign-receipt","stale-receipt"):
        # An independently authored synthetic observer reports the exact
        # KNOWN invented signal from fixture data. It is not generated by
        # inspecting a policy result, and does not represent a real host.
        host_binding=dict(b)
        if scenario=="foreign-receipt":host_binding["invocation_id"]="fixture-other-invocation"
        witness=canonical_json({"schema":"hook-signal.host-receipt.v1","simulated":True,"source_kind":"synthetic_host_observer",
           "receipt_id":"fixture-observer-receipt-01","binding":host_binding,"capture_sha256":capsha,
           "lifecycle_sha256":lifecycle_sha(decl),"signal_sha256":sha(SIGNAL),
           "route":{"source":"stdout_additional_context","destination":"model_context","bytes":len(SIGNAL),
                    "chars":len(SIGNAL.decode("ascii")),"utf16_units":len(SIGNAL.decode("ascii"))},
           "observation":"signal_observed","witness_seq":events[-1]["sequence"],"observed_ms":1150})
        decl["host_receipt_sha256"]=sha(witness)
    return check_bundle(decl,capture,witness)

def export_fixture(scenario,out_path):
    decl,capture,witness=fixture_bundle(scenario);root=Path(out_path)
    if root.exists() or root.is_symlink() or not root.parent.is_dir():_reject("fixture_output_not_fresh")
    source={"selection.json":canonical_json(decl),"capture.json":capture}
    if witness is not None:source["host-receipt.json"]=witness
    report={"schema":"hook-signal.fixture-manifest.v1","mode":"offline_fixture","scenario":scenario,
            "files":{name:{"sha256":sha(data),"size_bytes":len(data)} for name,data in source.items()}}
    source["manifest.json"]=canonical_json(report)
    try:root.mkdir()
    except OSError:_reject("fixture_output_not_fresh")
    created=[]
    try:
        for name,data in source.items():
            p=root/name
            with p.open("xb") as out:created.append(p);out.write(data)
    except BaseException:
        for p in reversed(created):
            try:p.unlink()
            except OSError:pass
        try:root.rmdir()
        except OSError:pass
        raise
    return report
