"""Inspect explicitly selected hook output and original scoped fixtures."""
from __future__ import annotations
import argparse
import json
from .fixtures import SCENARIOS
from .selection import export_fixture,SelectionError,fixture_bundle,load_bundle
from .local_diagnostic import SCENARIOS as LOCAL_SCENARIOS

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    modes=p.add_subparsers(dest="operation",required=True)
    d=modes.add_parser("demo",help="diagnose one original synthetic typed capture")
    d.add_argument("--scenario",choices=SCENARIOS,default="observed-synthetic")
    f=modes.add_parser("fixture",help="export original fixture to fresh directory")
    f.add_argument("--scenario",choices=SCENARIOS,default="observed-synthetic")
    f.add_argument("--output",required=True)
    v=modes.add_parser("verify",help="verify exact SHA-pinned local synthetic selected declaration/capture/optional host receipt")
    v.add_argument("--selection",required=True);v.add_argument("--selection-sha256",required=True)
    v.add_argument("--capture",required=True);v.add_argument("--host-receipt")
    local=modes.add_parser("demo-capture",help="run only fixed benign local Python fixture; actual subprocess vs synthetic routes")
    local.add_argument("--scenario",choices=("all",*LOCAL_SCENARIOS),default="all")
    local.add_argument("--output",help="optional fresh directory for JSON/HTML and own fixture records")
    from .inspect_output import EXPECTATIONS, STATES
    i=modes.add_parser("inspect-output",help="read two sanitized, explicitly selected stdout/stderr files; never execute a hook")
    i.add_argument("--stdout",required=True);i.add_argument("--stderr",required=True)
    i.add_argument("--sanitized",action="store_true",help="confirm both inputs are deliberately sanitized copies")
    i.add_argument("--complete",action="store_true",help="assert both streams are complete; not independently verified")
    i.add_argument("--event",required=True,help="declared hook event; only informational PostToolUse modeled")
    i.add_argument("--mode",required=True,choices=("sync","async","unknown"))
    i.add_argument("--state",choices=STATES,help="declared state; defaults to completed if exit code supplied, else unknown")
    i.add_argument("--exit-code",type=int,help="declared observed command exit code")
    i.add_argument("--expect",choices=EXPECTATIONS,help="compare an intended destination with the conditional model")
    i.add_argument("--format",choices=("json","html"),default="json")
    a=p.parse_args(argv)
    if a.operation=="inspect-output":
        from .inspect_output import inspect_files,print_report
        report,code=inspect_files(a.stdout,a.stderr,sanitized=a.sanitized,complete=a.complete,event=a.event,
                                  mode=a.mode,state=a.state,exit_code=a.exit_code,expected=a.expect)
        print_report(report,a.format)
        return code
    if a.operation=="demo-capture":
        from pathlib import Path
        from .local_diagnostic import DiagnosticError,run_scenario,run_all,export_diagnostic
        try:
            if a.output is not None:
                root=Path(a.output)
                if root.exists() or root.is_symlink() or not root.parent.is_dir():
                    raise DiagnosticError("local_diagnostic_output_not_fresh")
            runs=run_all() if a.scenario=="all" else (run_scenario(a.scenario),)
            result={"schema":"hook-signal.local-suite.v2","runs":[r.report for r in runs]}
            if a.output is not None:result["export"]=export_diagnostic(runs,a.output)
        except DiagnosticError as exc:
            print(json.dumps({"schema":"hook-signal.local-suite-hold.v2","status":"HOLD","reason":str(exc),
                "actual_real_hook_observed":False,"actual_delivery":"unknown","model_comprehension":"unknown"},sort_keys=True))
            return 2
        except (OSError,ImportError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            print(json.dumps({"schema":"hook-signal.local-suite-hold.v2","status":"HOLD","reason":"local_diagnostic_unavailable",
                "actual_real_hook_observed":False,"actual_delivery":"unknown","model_comprehension":"unknown"},sort_keys=True))
            return 2
        print(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False))
        return 0
    try:
        if a.operation=="fixture":result=export_fixture(a.scenario,a.output)
        else:
            from .coordinator import diagnose
            bundle=fixture_bundle(a.scenario) if a.operation=="demo" else load_bundle(a.selection,a.selection_sha256,a.capture,a.host_receipt)
            result=diagnose(*bundle)
    except SelectionError as e:
        result={"schema":"hook-signal.selection-hold.v1","mode":"offline_fixture","status":"HOLD","reason":str(e),
                "authorized":False,"live_ready":False,"actual_host_observed":False,"model_comprehension":"UNKNOWN"}
        print(json.dumps(result,sort_keys=True));return 2
    except (ImportError,ValueError,TypeError,AttributeError,KeyError,OSError,OverflowError,RecursionError):
        result={"schema":"hook-signal.selection-hold.v1","mode":"offline_fixture","status":"HOLD","reason":"selected_evidence_unavailable",
                "authorized":False,"live_ready":False,"actual_host_observed":False,"model_comprehension":"UNKNOWN"}
        print(json.dumps(result,sort_keys=True));return 2
    print(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False));return 0
if __name__=="__main__":raise SystemExit(main())
