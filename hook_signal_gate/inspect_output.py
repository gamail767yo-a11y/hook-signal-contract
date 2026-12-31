"""Read-only, user-selected hook output inspection; never a provider receipt."""
from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
from html import escape
import json
import os
import stat

from . import capture, policy

SCHEMA = "hook-signal.selected-output.v1"
LIMIT = capture.MAX_STREAM_BYTES
EXPECTATIONS = ("model_context", "user_warning", "model_feedback")
STATES = ("completed", "timeout", "launch_error", "cancelled", "unknown")
_BOUNDARY = (
    "Only the selected bytes were inspected. The hook event, exit code, "
    "completeness and timing are not independently observed. This is a "
    "conditional documentation model, not actual delivery or comprehension."
)
_HINTS = {
    "exit0_stderr_not_routed": "This narrow model does not route exit-0 stderr into model context. Review the documented output fields for this event.",
    "exit0_plain_stdout_not_routed": "Plain exit-0 stdout is not a modeled PostToolUse model-context channel. Review the documented structured output.",
    "posttooluse_exit0_json_routes": "The selected informational fields have modeled destinations. A user warning is distinct from model context.",
    "posttooluse_exit2_feedback": "The selected stderr is a modeled feedback candidate after the tool event. This does not undo a tool action.",
    "no_modeled_signal": "No nonblank supported informational signal was found in the selected output.",
    "exit2_no_nonblank_stderr": "No nonblank stderr was provided for modeled exit-2 feedback.",
    "capture_incomplete": "Select both complete sanitized streams before making a route prediction.",
    "process_not_completed": "Select a completed invocation with a known exit code to model synchronous routing.",
    "event_not_modeled": "This command models only synchronous informational Claude Code PostToolUse output.",
    "async_not_modeled": "Asynchronous or unknown mode requires lifecycle evidence outside this model.",
    "unsupported_control_fields": "Decision and permission/control fields are intentionally not interpreted.",
    "unsupported_output": "The selected JSON has an unsupported field or shape. No route is inferred.",
    "malformed_output": "Check for invalid UTF-8, malformed JSON or extra log lines. The output is not repaired.",
    "multiple_output": "The selected stdout contains multiple JSON objects. No single route is inferred.",
    "event_mismatch": "The structured hook event differs from the selected event.",
    "signal_limit_or_invalid": "A stream or signal is binary, too large, or invalid in this bounded model.",
    "exit_not_modeled": "The selected exit code is outside the modeled exit-0 and exit-2 cases.",
    "mixed_exit2_output": "This model does not interpret mixed structured/plain stdout plus exit-2 stderr.",
    "invalid_declarations": "Check the selected event, mode, state, exit code and expectation.",
    "sanitized_assertion_required": "Inspect only intentionally sanitized copies; no input file has been read.",
    "selected_file_unavailable": "One selected file could not be opened safely. No partial result is returned.",
    "selected_file_limit": "Select regular files no larger than 64 KiB each.",
    "selected_file_changed": "A selected file changed while being read. Retry with a stable sanitized snapshot.",
    "platform_not_supported": "The file selector requires POSIX no-follow and nonblocking open support.",
    "same_selected_file": "Select separate stdout and stderr files, including an empty file for an empty stream.",
    "inspection_unavailable": "The bounded inspection could not be completed.",
}


class InspectionError(ValueError):
    """Fixed public reason codes only; do not include paths or payloads."""


def _read_selected(path):
    # Reject blocking FIFO/device reads and final-component symlinks before
    # consuming bytes. POSIX only; no fallback to permissive platforms.
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise InspectionError("platform_not_supported")
    fd = None
    try:
        # lstat avoids opening known devices, directories or symlink paths.
        leaf = os.lstat(path)
        if not stat.S_ISREG(leaf.st_mode) or leaf.st_size > LIMIT:
            raise InspectionError("selected_file_limit")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
            raise InspectionError("selected_file_limit")
        if (leaf.st_dev, leaf.st_ino) != (before.st_dev, before.st_ino):
            raise InspectionError("selected_file_changed")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(LIMIT + 1)
            after = os.fstat(stream.fileno())
        signature = lambda m: (m.st_dev, m.st_ino, m.st_size, m.st_mtime_ns, m.st_ctime_ns)
        if len(raw) > LIMIT:
            raise InspectionError("selected_file_limit")
        if signature(before) != signature(after) or len(raw) != before.st_size:
            raise InspectionError("selected_file_changed")
        return raw, (before.st_dev, before.st_ino)
    except OSError:
        raise InspectionError("selected_file_unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)


def _stream(raw):
    try:
        signal = capture._signal(raw.decode("utf-8", "strict"))
    except (UnicodeError, ValueError):
        signal = None
    return capture.Stream(sha256(raw).hexdigest(), len(raw), len(raw), False, signal)


def _base(reason, *, expected=None):
    return {
        "schema": SCHEMA, "scope": "caller_selected_sanitized_files",
        "status": "unknown", "reason": reason, "hint": _HINTS.get(reason, _HINTS["inspection_unavailable"]),
        "selected_streams_read": False, "streams": {}, "declared": {},
        "output_shape": None, "modeled_routes": [], "expected_destination": expected,
        "expected_destination_modeled": None,
        "actual_execution": "unknown", "actual_delivery": "unknown",
        "model_comprehension": "unknown", "capture_authenticated": False,
        "actual_receipt_observed": False, "authorization_granted": False,
        "enforcement_verified": False, "boundary": _BOUNDARY,
    }


def _error_report(reason, expected=None):
    # Never echo arbitrary expected values supplied by API callers.
    return _base(reason if reason in _HINTS else "inspection_unavailable",
                 expected=expected if type(expected) is str and expected in EXPECTATIONS else None)


def inspect_files(stdout_path, stderr_path, *, sanitized=False, complete=False,
                  event, mode, state=None, exit_code=None, expected=None):
    """Inspect two explicit regular files. Return (report, CLI exit status)."""
    if sanitized is not True:
        return _error_report("sanitized_assertion_required", expected), 2
    if (type(complete) is not bool or type(event) is not str or type(mode) is not str
            or mode not in ("sync", "async", "unknown")
            or state is not None and (type(state) is not str or state not in STATES)
            or expected is not None and (type(expected) is not str or expected not in EXPECTATIONS)
            or exit_code is not None and (type(exit_code) is not int or not 0 <= exit_code <= 255)
            or state is not None and state != "completed" and exit_code is not None):
        return _error_report("invalid_declarations", expected), 2
    if state is None:
        state = "completed" if exit_code is not None else "unknown"
    try:
        so_raw, so_id = _read_selected(stdout_path)
        se_raw, se_id = _read_selected(stderr_path)
        if so_id == se_id:
            raise InspectionError("same_selected_file")
        so, se = _stream(so_raw), _stream(se_raw)
        output = None
        if not complete:
            reason = "capture_incomplete"
        elif event != "PostToolUse":
            reason = "event_not_modeled"
        elif mode != "sync":
            reason = "async_not_modeled"
        elif state != "completed" or exit_code is None:
            reason = "process_not_completed"
        else:
            output = capture._interpret_stdout(so_raw, event)
            result = policy._classify_complete_streams(
                so, se, output, exit_code, capture.Signal, capture.Output, {})
            reason = result.reason
        report = _base(reason, expected=expected)
        report.update(selected_streams_read=True,
            declared={"event": event if event in capture.EVENTS else "unmodeled",
                      "mode": mode, "state": state, "exit_code": exit_code,
                      "completeness": "user_asserted" if complete else "unknown",
                      "sanitized_copy": "user_asserted", "timing": "unknown"},
            streams={name: {"bytes": item.observed_bytes, "sha256": item.sha256,
                            "utf8": item.signal is not None}
                     for name, item in (("stdout", so), ("stderr", se))})
        if output is not None:
            report.update(status=result.status, reason=result.reason, output_shape=output.shape,
                          modeled_routes=[asdict(route) for route in result.routes])
            if expected is not None and result.status != "unknown":
                report["expected_destination_modeled"] = any(
                    route.destination == expected for route in result.routes)
                if not report["expected_destination_modeled"]:
                    report["hint"] += " The declared expected destination is not predicted."
        return report, 0
    except InspectionError as exc:
        return _error_report(str(exc), expected), 2
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError, OSError):
        return _error_report("inspection_unavailable", expected), 2


def render_report(report):
    """Self-contained, metadata-only report with no scripts or network assets."""
    e = lambda value: escape(str(value), quote=True)
    label = {"eligible_signal": "MODELED ROUTE", "not_routed": "NO MODELED ROUTE",
             "unknown": "UNKNOWN"}.get(report["status"], "UNKNOWN")
    expected = report["expected_destination_modeled"]
    expected_label = "UNKNOWN" if expected is None else "Modeled match" if expected else "Not modeled"
    rows = "".join(f"<tr><th scope='row'>{e(name)}</th><td>{e(data['bytes'])}</td><td>{e(data['utf8'])}</td><td><code>{e(data['sha256'])}</code></td></tr>"
                   for name, data in report["streams"].items())
    routes = "".join(f"<tr><td>{e(row['source'])}</td><td>{e(row['destination'])}</td><td>{e(row['bytes'])}</td><td><code>{e(row['sha256'])}</code></td></tr>"
                     for row in report["modeled_routes"])
    declared = "".join(f"<li><strong>{e(key)}:</strong> {e(value)}</li>" for key, value in report["declared"].items())
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hook Signal Contract | Selected output</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#111827;color:#e5e7eb;font:16px/1.6 system-ui,sans-serif}}main{{max-width:980px;margin:auto;padding:2rem 1rem}}
small{{color:#a7f3d0;letter-spacing:.08em}}h1{{line-height:1.15}}h2{{margin:0 0 .7rem}}section{{padding:1.15rem;margin:1rem 0;background:#1f2937;border:1px solid #374151;border-radius:.9rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:1rem}}.grid section{{margin:0}}.strong{{font-size:1.4rem;font-weight:bold;color:#fcd34d}}
table{{width:100%;border-collapse:collapse;min-width:510px}}th,td{{text-align:left;padding:.6rem;border-bottom:1px solid #4b5563}}.scroll{{overflow:auto;max-width:100%}}code{{overflow-wrap:anywhere;word-break:break-all;color:#c4b5fd}}a{{color:#a7f3d0}}.muted{{color:#d1d5db}}li{{overflow-wrap:anywhere}}@media(max-width:450px){{main{{padding:1rem .75rem}}section{{padding:.9rem}}}}
</style></head><body><main>
<header><small>HOOK SIGNAL CONTRACT · SELECTED OUTPUT</small><h1>Did the selected output have a modeled destination?</h1><p>{e(report['boundary'])}</p></header>
<div class="grid"><section><h2>Protocol model</h2><p class="strong">{e(label)}</p><p>{e(report['reason'])}</p></section>
<section><h2>Expected destination</h2><p>{e(report['expected_destination'] or 'Not selected')}</p><p class="strong">{e(expected_label)}</p></section>
<section><h2>Actual delivery</h2><p class="strong">UNKNOWN</p><p>Actual execution, receipt and model comprehension are not established.</p></section></div>
<section><h2>Diagnostic hint</h2><p>{e(report['hint'])}</p></section>
<section><h2>User declarations (unverified)</h2><ul>{declared or '<li>No admitted declarations</li>'}</ul></section>
<section><h2>Selected channel bytes</h2><div class="scroll"><table><thead><tr><th>Channel</th><th>Bytes</th><th>UTF-8</th><th>SHA-256 of selected bytes</th></tr></thead><tbody>{rows or '<tr><td colspan="4">No selected streams reported</td></tr>'}</tbody></table></div></section>
<section><h2>Conditional modeled routes</h2><div class="scroll"><table><thead><tr><th>Source</th><th>Destination</th><th>Bytes</th><th>Signal SHA-256</th></tr></thead><tbody>{routes or '<tr><td colspan="4">No route established by the model</td></tr>'}</tbody></table></div></section>
<footer class="muted">No raw payloads or file paths are included. Hashes identify selected content, not host authenticity. Do not treat this report as permission or proof of delivery.</footer></main></body></html>"""


def print_report(report, output_format):
    print(render_report(report) if output_format == "html" else
          json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False))
