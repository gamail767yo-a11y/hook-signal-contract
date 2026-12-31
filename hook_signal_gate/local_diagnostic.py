"""Actual local execution of fixed benign Python fixture, no real hooks/agents.

Separate facts: local child/pipe/timing observation, documentation-modeled
protocol, synthetic host receipt. No external commands, arbitrary hook paths,
credential inheritance, permission change, or real delivery/comprehension.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from hashlib import sha256
import hmac
import html
import json
import os
from pathlib import Path
import secrets
import selectors
import stat
import subprocess
import sys
import tempfile
import time

from .evidence import EvidenceLedger
from .fixtures import canonical_json
from .selection import lifecycle_sha, check_bundle

SCENARIOS=("stderr-exit0","structured-context","user-warning","exit2-feedback",
           "timeout","truncation","invalid-json","duplicate","stale")
_WORKER_CASE={name:("structured-context" if name in ("duplicate","stale") else name)
              for name in SCENARIOS}
_WORKER_SHA256="1f8a69a46a31498300790c60c1d251dc4c3ef1efec1dad4949f18e2c5c370da7"
MAX_WORKER_SOURCE_BYTES=4096
CAPTURE_BYTES=8192                 # retained per stream
MAX_STREAM_READ=131072             # hard per-stream reader budget
READ_CHUNK=4096
NORMAL_TIMEOUT_MS=1500
TIMEOUT_FIXTURE_MS=250
MAX_LIFECYCLE_AGE_MS=5000
RECEIPT_AGE_MS=600
_CLEANUP_SECONDS=1.0
_PROFILE="claude-code-hooks-docs-2026-12-31-subset-v1"
_VERSION="2.1.358"


class DiagnosticError(ValueError):
    """Fixed safe error only. No paths, source or inherited environment."""


def _hash(data):return sha256(data).hexdigest()


def _scenario(name):
    if type(name) is not str or name not in SCENARIOS:raise DiagnosticError("unknown_local_fixture")
    return _WORKER_CASE[name]


def _worker_source():
    """Read exact bounded original worker bytes, never execute a path."""
    p=Path(__file__).resolve().parent/"_local_fixture_worker.py"
    try:
        if p.is_symlink():raise DiagnosticError("fixture_worker_identity_mismatch")
        fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=MAX_WORKER_SOURCE_BYTES:
                raise DiagnosticError("fixture_worker_identity_mismatch")
            source=f.read(MAX_WORKER_SOURCE_BYTES+1)
    except OSError:raise DiagnosticError("fixture_worker_unavailable") from None
    if len(source)>MAX_WORKER_SOURCE_BYTES or not hmac.compare_digest(_hash(source),_WORKER_SHA256):
        raise DiagnosticError("fixture_worker_identity_mismatch")
    try:return source.decode("ascii","strict"),_hash(source)
    except UnicodeError:raise DiagnosticError("fixture_worker_identity_mismatch") from None


class _Clock:
    def __init__(self):self._origin=time.monotonic_ns()
    def ms(self):return (time.monotonic_ns()-self._origin)//1_000_000


@dataclass(frozen=True)
class StreamObservation:
    retained:bytes
    bytes_read:int
    total_bytes:int|None
    truncated:bool

    def wire(self):
        return {"data_b64":base64.b64encode(self.retained).decode("ascii"),
                "observed_bytes":len(self.retained),"total_bytes":self.total_bytes,
                "truncated":self.truncated}

    def public(self):
        return {"captured_bytes":len(self.retained),"bytes_read":self.bytes_read,
                "total_bytes":self.total_bytes,"truncated":self.truncated}


class _Reader:
    def __init__(self):
        self.retained=bytearray();self.count=0;self.eof=False
    def consume(self,fd):
        # Do not exceed the hard read budget, even when a child produces data
        # faster than the deadline. No unbounded communicate()/read().
        budget=MAX_STREAM_READ-self.count
        if budget<=0:return False
        try:data=os.read(fd,min(READ_CHUNK,budget))
        except BlockingIOError:return True
        if not data:
            self.eof=True;return True
        self.count+=len(data)
        remain=CAPTURE_BYTES-len(self.retained)
        if remain>0:self.retained.extend(data[:remain])
        return self.count<MAX_STREAM_READ
    def observed(self):
        return StreamObservation(bytes(self.retained),self.count,self.count if self.eof else None,
                                 not self.eof or self.count>len(self.retained))


@dataclass(frozen=True)
class LocalObservation:
    worker_case:str
    artifact_sha256:str
    timeout_ms:int
    prepared_ms:int
    started_ms:int|None
    ended_ms:int
    returncode:int|None
    capture_state:str
    launched:bool
    reaped:bool
    killed_by_harness:bool
    pipes_closed:bool
    output_budget_exhausted:bool
    stdout:StreamObservation
    stderr:StreamObservation

    def public(self):
        return {"worker_case":self.worker_case,"timeout_ms":self.timeout_ms,
                "prepared_ms":self.prepared_ms,"started_ms":self.started_ms,
                "ended_ms":self.ended_ms,
                "elapsed_ms":None if self.started_ms is None else self.ended_ms-self.started_ms,
                "returncode":self.returncode,"capture_state":self.capture_state,
                "launched":self.launched,"reaped":self.reaped,
                "killed_by_harness":self.killed_by_harness,"pipes_closed":self.pipes_closed,
                "output_budget_exhausted":self.output_budget_exhausted,
                "stdout":self.stdout.public(),"stderr":self.stderr.public()}


def _kill_child(proc):
    # Only the exact child handle returned by our own fixed-code spawn.
    # Worker never creates descendants. No named-process scan/group kill.
    if proc.poll() is not None:return False
    try:proc.kill();return True
    except ProcessLookupError:return False


def _observe_worker(name,clock):
    case=_scenario(name)
    if (os.name!="posix" or sys.platform not in ("linux","darwin")
            or type(sys.executable) is not str or not os.path.isabs(sys.executable)):
        raise DiagnosticError("local_fixture_platform_unsupported")
    source,artifact=_worker_source()
    timeout_ms=TIMEOUT_FIXTURE_MS if case=="timeout" else NORMAL_TIMEOUT_MS
    prepared_ms=clock.ms()
    readers={"stdout":_Reader(),"stderr":_Reader()}
    for r in readers.values():r.eof=False
    proc=None;sel=None;pipes={};killed=False;reaped=False;pipes_closed=False;hard_cap=False
    state="unknown";started_ms=None;ended_ms=prepared_ms;returncode=None
    with tempfile.TemporaryDirectory(prefix="hook-signal-inert-fixture-") as cwd:
        try:
            try:
                # Fixed verified in-repo source executed from the exact bytes
                # already checked; no TOCTOU on a later executable script path.
                # The selected Python interpreter is this trusted local runtime.
                # No shell, stdin, arbitrary args, inherited environment or
                # user/project cwd. This is not an OS security sandbox.
                proc=subprocess.Popen([sys.executable,"-I","-S","-B","-c",source,case],
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    cwd=cwd,env={"LANG":"C","LC_ALL":"C"},shell=False,close_fds=True,
                    start_new_session=True,bufsize=0)
            except OSError:
                ended_ms=clock.ms()
                for r in readers.values():r.eof=True
                return LocalObservation(case,artifact,timeout_ms,prepared_ms,None,ended_ms,None,
                    "launch_error",False,False,False,True,False,
                    readers["stdout"].observed(),readers["stderr"].observed())
            started_ms=clock.ms()
            started_ns=time.monotonic_ns()
            deadline=started_ns+timeout_ms*1_000_000
            pipes={"stdout":proc.stdout,"stderr":proc.stderr}
            sel=selectors.DefaultSelector()
            for stream,pipe in pipes.items():
                os.set_blocking(pipe.fileno(),False)
                sel.register(pipe,selectors.EVENT_READ,stream)
            timed_out=False
            def drain(deadline_ns):
                nonlocal hard_cap
                remaining=(deadline_ns-time.monotonic_ns())/1e9
                if remaining<=0:return
                for key,_ in sel.select(min(remaining,.025)):
                    reader=readers[key.data]
                    if not reader.consume(key.fileobj.fileno()):
                        hard_cap=True
                        return
                    if reader.eof:sel.unregister(key.fileobj)
            while sel.get_map() or proc.poll() is None:
                if time.monotonic_ns()>=deadline:
                    timed_out=True;break
                drain(deadline)
                if hard_cap:break
            if timed_out or hard_cap:
                killed=_kill_child(proc) or killed
            try:returncode=proc.wait(timeout=_CLEANUP_SECONDS)
            except subprocess.TimeoutExpired:
                killed=_kill_child(proc) or killed
                try:returncode=proc.wait(timeout=_CLEANUP_SECONDS)
                except subprocess.TimeoutExpired:raise DiagnosticError("fixture_child_cleanup_failed") from None
            reaped=True
            # After a timeout, drain remaining bounded bytes from the now
            # reaped child until EOF, with a separate short cleanup deadline.
            # Hard-cap abort intentionally does not claim a full stream total.
            if not hard_cap:
                cleanup_deadline=time.monotonic_ns()+int(_CLEANUP_SECONDS*1e9)
                while sel.get_map() and time.monotonic_ns()<cleanup_deadline:
                    drain(cleanup_deadline)
                    if hard_cap:break
            ended_ms=clock.ms()
            if hard_cap:state="unknown"
            elif timed_out or ended_ms-started_ms>timeout_ms:state="timeout"
            elif type(returncode) is int and 0<=returncode<=255:state="completed"
            else:state="unknown"
            if state=="timeout" and ended_ms-started_ms<timeout_ms:
                # Timing must be actual and ordered; if coarse clock rounding
                # cannot witness elapsed timeout, don't invent a timestamp.
                state="unknown"
        finally:
            # Close every own handle even if waiting/reaping itself fails.
            try:
                if proc is not None:
                    if proc.poll() is None:
                        killed=_kill_child(proc) or killed
                        try:returncode=proc.wait(timeout=_CLEANUP_SECONDS)
                        except subprocess.TimeoutExpired:raise DiagnosticError("fixture_child_cleanup_failed") from None
                    else:returncode=proc.wait()
                    reaped=True
            finally:
                if sel is not None:sel.close()
                for pipe in pipes.values():pipe.close()
                pipes_closed=all(pipe.closed for pipe in pipes.values())
    return LocalObservation(case,artifact,timeout_ms,prepared_ms,started_ms,ended_ms,returncode,
        state,True,reaped,killed,pipes_closed,hard_cap,readers["stdout"].observed(),readers["stderr"].observed())


@dataclass(frozen=True)
class _KnownRoute:
    source:str
    destination:str
    text:bytes


def _collect_known_output(observation):
    """Separate own collector, fixed independently declared fixture expectation.

    Read actual captured bytes, not the predictor or its route metadata.
    Matching bytes can create a *synthetic* host-route witness only. Never a
    real Claude/Codex delivery receipt.
    """
    if (type(observation) is not LocalObservation or not observation.launched
            or not observation.reaped or not observation.pipes_closed
            or observation.capture_state!="completed" or observation.stdout.truncated
            or observation.stderr.truncated
            or any(x.total_bytes!=len(x.retained) or x.bytes_read!=len(x.retained)
                   for x in (observation.stdout,observation.stderr))):
        return None
    case=observation.worker_case
    out=observation.stdout.retained;err=observation.stderr.retained
    if (case=="structured-context" and observation.returncode==0 and not err
            and out==b'{"hookSpecificOutput":{"additionalContext":"local synthetic context A","hookEventName":"PostToolUse"}}\n'):
        return _KnownRoute("stdout_additional_context","model_context",b"local synthetic context A")
    if (case=="user-warning" and observation.returncode==0 and not err
            and out==b'{"systemMessage":"local synthetic user warning"}\n'):
        return _KnownRoute("stdout_system_message","user_warning",b"local synthetic user warning")
    if (case=="exit2-feedback" and observation.returncode==2 and out==b" \t\n"
            and err==b"local synthetic stderr feedback\n"):
        return _KnownRoute("stderr_exit2","model_feedback",b"local synthetic stderr feedback\n")
    return None


def _binding(name,obs):
    nonce=secrets.token_hex(12)
    return {"provider":"claude_code","harness_version":_VERSION,"protocol_profile":_PROFILE,
        "platform":"macos" if sys.platform=="darwin" else "linux",
        "config_sha256":_hash(canonical_json({"fixture":name,"worker":obs.worker_case,
                             "timeout_ms":obs.timeout_ms,"capture_bytes":CAPTURE_BYTES,"max_read":MAX_STREAM_READ})),
        "artifact_sha256":obs.artifact_sha256,"input_sha256":_hash(canonical_json({"own_fixture":name})),
        "lifecycle_id":"fixture-lifecycle-"+nonce,"session_id":"fixture-session-"+nonce,
        "event_id":"fixture-event-"+nonce,"hook_id":"fixture-hook-"+nonce,
        "invocation_id":"fixture-invocation-"+nonce,"event":"PostToolUse","mode":"sync",
        "on_failure":"default","seq":1}


def _capture(binding,obs):
    return canonical_json({"schema":"hook-signal.capture.v1","simulated":True,"binding":binding,
        "timing":{"started_ms":obs.started_ms,"ended_ms":obs.ended_ms,"timeout_ms":obs.timeout_ms},
        "process":{"state":obs.capture_state,"exit_code":obs.returncode if obs.capture_state=="completed" else None},
        "stdout":obs.stdout.wire(),"stderr":obs.stderr.wire()})


@dataclass(frozen=True)
class DiagnosticRun:
    report:dict
    capture_bytes:bytes
    selection:dict
    host_receipt_bytes:bytes|None


def run_scenario(name):
    """Run one fixed benign local subprocess and compose its synthetic evidence."""
    _scenario(name)
    clock=_Clock()
    obs=_observe_worker(name,clock)
    binding=_binding(name,obs)
    cap=_capture(binding,obs);capsha=_hash(cap)
    events=[];timeline=[]
    def event(kind,ms,digest=None):
        events.append({"binding":dict(binding),"sequence":len(events)+1,"observed_at_ms":ms,
                       "kind":kind,"capture_sha256":digest})
    def line(kind,ms,layer,detail):
        timeline.append({"sequence":len(timeline)+1,"elapsed_ms":ms,
                         "kind":kind,"layer":layer,"detail":detail})
    # These are own fixture chronology records projected from actual local
    # observations, never real host registration or hook invocation.
    event("registered",obs.prepared_ms)
    line("fixture_prepared",obs.prepared_ms,"actual_local","Verified fixed worker source and selected fixture")
    if obs.started_ms is not None:
        event("started",obs.started_ms)
        line("local_process_started",obs.started_ms,"actual_local","Own Python worker launch observed")
    event(obs.capture_state,obs.ended_ms,capsha)
    line("local_process_ended",obs.ended_ms,"actual_local",
         "Own child reaped" if obs.reaped else "Launch failed; no child claimed")
    line("capture_sealed",clock.ms(),"actual_local","Separate bounded stdout and stderr captured")
    known=_collect_known_output(obs)
    if known is not None:
        event("host_observation_slot",clock.ms())
        line("collector_match",events[-1]["observed_at_ms"],"synthetic_route",
             "Independent own collector matched expected fixture bytes; not real agent delivery")
    declaration={"schema":"hook-signal.selection.v1","simulated":True,"binding":binding,
        "capture_sha256":capsha,"created_ms":0,"now_ms":clock.ms(),
        "max_lifecycle_age_ms":MAX_LIFECYCLE_AGE_MS,"max_receipt_age_ms":RECEIPT_AGE_MS,
        "events":events,"host_receipt_sha256":None}
    declaration["lifecycle_sha256"]=lifecycle_sha(declaration)
    receipt=None
    if known is not None:
        slot=events[-1]
        text=known.text.decode("utf8","strict")
        # Independent known local fixture expectation, never derived from
        # policy/evidence prediction. Slot pins exact selected chronology.
        receipt=canonical_json({"schema":"hook-signal.host-receipt.v1","simulated":True,
            "source_kind":"synthetic_host_observer","receipt_id":"fixture-receipt-"+secrets.token_hex(12),
            "binding":dict(binding),"capture_sha256":capsha,"lifecycle_sha256":declaration["lifecycle_sha256"],
            "signal_sha256":_hash(known.text),
            "route":{"source":known.source,"destination":known.destination,"bytes":len(known.text),
                     "chars":len(text),"utf16_units":len(text.encode("utf-16-le"))//2},
            "observation":"signal_observed","witness_seq":slot["sequence"],"observed_ms":slot["observed_at_ms"]})
        declaration["host_receipt_sha256"]=_hash(receipt)
    declaration["now_ms"]=clock.ms()
    ledger=EvidenceLedger.from_selected(cap,expected_capture_sha256=capsha,
        expected_binding=binding,lifecycle_events=events,lifecycle_created_ms=0,
        expected_lifecycle_sha256=declaration["lifecycle_sha256"],now_ms=declaration["now_ms"],
        max_lifecycle_age_ms=MAX_LIFECYCLE_AGE_MS,max_receipt_age_ms=RECEIPT_AGE_MS)
    attempts=[]
    def attempt_receipt():
        ms=clock.ms()
        attempt=ledger.record_host_receipt(receipt,expected_receipt_sha256=declaration["host_receipt_sha256"],now_ms=ms)
        attempts.append({"sequence":len(attempts)+1,"elapsed_ms":ms,"accepted":attempt.accepted,
                         "reason":attempt.reason})
        line("synthetic_receipt_attempt",ms,"synthetic_route",
             "Accepted exact fixture witness" if attempt.accepted else "Held synthetic witness: "+attempt.reason)
    if receipt is not None:
        attempt_receipt()
        if name=="duplicate":attempt_receipt()
        if name=="stale":
            # Real elapsed time, not a fabricated future clock. Bounded by
            # selected receipt age; no external service or process waiting.
            expires=events[-1]["observed_at_ms"]+RECEIPT_AGE_MS+1
            while clock.ms()<expires:time.sleep(min(.05,(expires-clock.ms())/1000+.001))
            line("receipt_age_elapsed",clock.ms(),"actual_local","Local monotonic receipt age elapsed")
    finished=clock.ms()
    public=ledger.public_report(now_ms=finished,alias_key=secrets.token_bytes(32))
    declaration["now_ms"]=finished
    check_bundle(declaration,cap,receipt)
    line("diagnostic_complete",finished,"synthetic_route","Current selected synthetic result: "+public["verdict"])
    report={"schema":"hook-signal.local-diagnostic.v2","mode":"actual_local_inert_fixture",
        "scenario":name,"local_process":obs.public(),"timeline":timeline,
        "collector_matched":known is not None,"receipt_attempts":attempts,"synthetic_evidence":public,
        "actual_real_hook_observed":False,"actual_agent_observed":False,
        "actual_delivery":"unknown","model_comprehension":"unknown","action_authorized":False,
        "enforcement_verified":False,"source_authenticated":False,"live_ready":False,
        "receipt_history_replay":"rerun_local_fixture" if name=="duplicate" else "single_selected_fixture"}
    return DiagnosticRun(report,cap,declaration,receipt)


def run_all():
    return tuple(run_scenario(name) for name in SCENARIOS)


def _esc(value):
    return html.escape(str(value),quote=True)


def render_timeline(runs):
    """Self-contained static report, no scripts, raw logs or external assets."""
    cards=[]
    for run in runs:
        r=run.report;p=r["local_process"];s=r["synthetic_evidence"]
        stream_rows="".join(
            f'<div class="stream"><b>{label}</b><span>{_esc(row["captured_bytes"])} captured / {_esc(row["total_bytes"] if row["total_bytes"] is not None else "unknown")} total bytes</span><span>{"truncated" if row["truncated"] else "complete"}</span></div>'
            for label,row in (("stdout",p["stdout"]),("stderr",p["stderr"])))
        routes=", ".join(_esc(x["destination"]) for x in s["predicted_routes"]) or "none"
        observed=s["observed_route"]["destination"] if s["observed_route"] else "none"
        timeline="".join(f'<li><time>{_esc(x["elapsed_ms"])} ms</time><span class="layer">{_esc(x["layer"].replace("_"," "))}</span><span>{_esc(x["detail"])}</span></li>' for x in r["timeline"])
        cards.append(f'''<article><header><h2>{_esc(r["scenario"])}</h2><strong class="{'good' if s['verdict']=='PASS' else 'hold'}">{_esc(s["verdict"])} · synthetic receipt</strong></header>
        <div class="grid"><section><h3>Actual local process</h3><p><b>{_esc(p["capture_state"])}</b> · return code {_esc(p["returncode"] if p["returncode"] is not None else "unknown")} · {_esc(p["elapsed_ms"] if p["elapsed_ms"] is not None else "unknown")} ms</p>{stream_rows}<p>Reaped: {_esc(p["reaped"])} · killed by harness: {_esc(p["killed_by_harness"])} · pipes closed: {_esc(p["pipes_closed"])}</p></section>
        <section><h3>Modeled protocol</h3><p><b>{_esc(s["policy_status"])}</b></p><p>{_esc(s["policy_reason"])}</p><p>Prospective: {routes}</p></section>
        <section><h3>Synthetic witness</h3><p><b>{_esc(s["receipt_status"])}</b></p><p>{_esc(s["reason"])}</p><p>Observed fixture route: {_esc(observed)}</p><p>Actual agent delivery / comprehension: <b>UNKNOWN</b></p></section></div>
        <ol class="timeline">{timeline}</ol></article>''')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hook Signal Contract · local fixture diagnostic</title><style>
*{box-sizing:border-box}body{margin:0;background:#101622;color:#e6eefc;font:15px/1.55 system-ui,sans-serif;padding:32px}main{max-width:1150px;margin:auto}h1{font-size:clamp(1.6rem,4vw,2.5rem);margin:0}h2{margin:0;font-size:1.2rem;overflow-wrap:anywhere}h3{font-size:.95rem;margin:0;color:#9ebff5}p{margin:.55rem 0;overflow-wrap:anywhere}article{background:#182235;border:1px solid #354560;border-radius:16px;padding:20px;margin:20px 0}header{display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap}header strong{font-size:.85rem} .good{color:#6de5b1}.hold{color:#ffcf77}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:16px 0}section{background:#101a2b;padding:14px;border-radius:10px;min-width:0}.stream{display:flex;flex-direction:column;border-top:1px solid #344159;padding:8px 0;color:#d7e3f9}.timeline{list-style:none;margin:0;padding:0}.timeline li{display:grid;grid-template-columns:80px 140px minmax(0,1fr);gap:8px;padding:8px 0;border-top:1px solid #344159;overflow-wrap:anywhere}time{font-variant-numeric:tabular-nums;color:#adc6f7}.layer{font-size:.8rem;color:#bac8df}.note{border-left:4px solid #ffcf77;padding:12px 16px;background:#20293a;margin:18px 0} @media(max-width:700px){body{padding:12px}.grid{grid-template-columns:1fr}.timeline li{grid-template-columns:65px minmax(0,1fr)}.timeline li span:last-child{grid-column:2}}
</style><main><h1>Hook Signal Contract v0.2</h1><p>Actual local Python fixture process · separate protocol model · synthetic host witness</p><div class="note">No actual Claude Code or Codex hook, no provider delivery, no model comprehension, no permission or enforcement proof. A PASS below means only an exact current synthetic receipt matched.</div>'''+ "".join(cards)+'''</main></html>'''


def export_diagnostic(runs,output):
    """Fresh owned directory only; fixed artifact names and no existing edits."""
    root=Path(output)
    if root.exists() or root.is_symlink() or not root.parent.is_dir():
        raise DiagnosticError("local_diagnostic_output_not_fresh")
    if type(runs) is not tuple or not runs or len(runs)>len(SCENARIOS):
        raise DiagnosticError("local_diagnostic_inventory_invalid")
    if any(type(r) is not DiagnosticRun or type(r.report) is not dict or
           type(r.report.get("scenario")) is not str or r.report["scenario"] not in SCENARIOS for r in runs):
        raise DiagnosticError("local_diagnostic_inventory_invalid")
    names=[r.report["scenario"] for r in runs]
    if len(set(names))!=len(names):raise DiagnosticError("local_diagnostic_inventory_invalid")
    files={"timeline.html":render_timeline(runs).encode("utf8"),
           "diagnostic.json":canonical_json({"schema":"hook-signal.local-suite.v2","runs":[r.report for r in runs]})}
    for run in runs:
        name=run.report["scenario"]
        files[name+"/capture.json"]=run.capture_bytes
        files[name+"/selection.json"]=canonical_json(run.selection)
        files[name+"/report.json"]=canonical_json(run.report)
        if run.host_receipt_bytes is not None:files[name+"/host-receipt.json"]=run.host_receipt_bytes
    files["manifest.json"]=canonical_json({"schema":"hook-signal.local-suite-manifest.v2",
        "files":{name:{"sha256":_hash(data),"size_bytes":len(data)} for name,data in files.items()}})
    try:root.mkdir(mode=0o700)
    except OSError:raise DiagnosticError("local_diagnostic_output_not_fresh") from None
    created=[];dirs=[]
    try:
        for name,data in files.items():
            p=root/name
            if p.parent!=root and not p.parent.exists():
                p.parent.mkdir(mode=0o700);dirs.append(p.parent)
            with p.open("xb") as f:created.append(p);f.write(data)
    except BaseException:
        for p in reversed(created):
            try:p.unlink()
            except OSError:pass
        for d in reversed(dirs):
            try:d.rmdir()
            except OSError:pass
        try:root.rmdir()
        except OSError:pass
        raise
    return {"schema":"hook-signal.local-suite-export.v2","scenario_count":len(runs),
            "manifest_sha256":_hash(files["manifest.json"]),
            "actual_real_hook_observed":False,"actual_delivery":"unknown","model_comprehension":"unknown"}
