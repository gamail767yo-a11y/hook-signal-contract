"""Decode a bounded, already-selected synthetic hook capture; never run a hook.

Protocol shapes are evidence only. No stdout/stderr content is returned as an
instruction or arbitrary text. A valid capture is not a delivered warning,
enforced decision, real client observation, or permission.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any

SCHEMA = "hook-signal.capture.v1"
PROVIDER = "claude_code"
HARNESS_VERSION = "2.1.358"
PROTOCOL_PROFILE = "claude-code-hooks-docs-2026-12-31-subset-v1"
PLATFORMS = frozenset(("linux", "macos", "windows"))
EVENTS = frozenset(("PreToolUse", "PostToolUse", "SessionStart", "Stop"))
MODES = frozenset(("sync", "async"))
ON_FAILURE = frozenset(("continue", "block", "default"))
PROCESS_STATES = frozenset(("completed", "timeout", "launch_error", "unknown",
                            "pending", "cancelled"))
MAX_CAPTURE_BYTES = 256 * 1024
MAX_STREAM_BYTES = 64 * 1024  # observed bytes per stream
MAX_TOTAL_STREAM_BYTES = 16 * 1024 * 1024  # bounded declared total if truncated
MAX_TIMEOUT_MS = 3_600_000
MAX_INTEGER = (1 << 53) - 1
MAX_DEPTH = 16
MAX_TOKENS = 4096
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_TOP = frozenset(("schema", "simulated", "binding", "timing", "process", "stdout", "stderr"))
_BINDING = frozenset(("provider", "harness_version", "protocol_profile", "platform",
                      "config_sha256", "artifact_sha256", "input_sha256", "lifecycle_id",
                      "session_id", "event_id", "hook_id", "invocation_id", "event",
                      "mode", "on_failure", "seq"))
_TIMING = frozenset(("started_ms", "ended_ms", "timeout_ms"))
_PROCESS = frozenset(("state", "exit_code"))
_STREAM = frozenset(("data_b64", "observed_bytes", "total_bytes", "truncated"))
_OUTPUT = frozenset(("hookSpecificOutput", "systemMessage", "decision", "reason",
                     "continue", "stopReason"))
_SPECIFIC = frozenset(("hookEventName", "additionalContext", "permissionDecision"))
_WS = " \t\r\n"


@dataclass(frozen=True, slots=True)
class Binding:
    provider: str
    harness_version: str
    protocol_profile: str
    platform: str
    config_sha256: str
    artifact_sha256: str
    input_sha256: str
    lifecycle_id: str
    session_id: str
    event_id: str
    hook_id: str
    invocation_id: str
    event: str
    mode: str
    on_failure: str
    seq: int


@dataclass(frozen=True, slots=True)
class Timing:
    started_ms: int | None
    ended_ms: int | None
    timeout_ms: int


@dataclass(frozen=True, slots=True)
class Process:
    state: str
    exit_code: int | None


@dataclass(frozen=True, slots=True)
class Signal:
    sha256: str
    bytes: int
    chars: int
    utf16_units: int
    nonblank: bool


@dataclass(frozen=True, slots=True)
class Stream:
    sha256: str  # exact captured bytes, not inferred full stream
    observed_bytes: int
    total_bytes: int | None
    truncated: bool
    signal: Signal | None


@dataclass(frozen=True, slots=True)
class Output:
    shape: str  # see _interpret; no raw output
    hook_event_name: str | None = None
    additional_context: Signal | None = None
    system_message: Signal | None = None
    decision: str | None = None
    permission_decision: str | None = None
    continue_flag: bool | None = None
    reason: Signal | None = None
    stop_reason: Signal | None = None
    present_fields: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CaptureResult:
    status: str  # valid | invalid | unsupported
    reason: str
    capture_sha256: str | None
    byte_length: int
    binding: Binding | None = None
    timing: Timing | None = None
    process: Process | None = None
    stdout: Stream | None = None
    stderr: Stream | None = None
    output: Output | None = None


class _Invalid(ValueError):
    pass


def _bad(reason: str) -> None:
    raise _Invalid(reason)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _object(obj: Any, fields: frozenset[str], reason: str) -> dict[str, Any]:
    if type(obj) is not dict or obj.keys() != fields:
        _bad(reason)
    return obj


def _id(value: Any) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        _bad("invalid_identifier")
    return value


def _digest(value: Any) -> str:
    if type(value) is not str or not _SHA.fullmatch(value):
        _bad("invalid_digest")
    return value


def _integer(value: Any, minimum: int = 0, maximum: int = MAX_INTEGER) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _bad("invalid_integer")
    return value


def _optional_integer(value: Any, minimum: int = 0, maximum: int = MAX_INTEGER) -> int | None:
    return None if value is None else _integer(value, minimum, maximum)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = {}
    for key, val in pairs:
        if key in out:
            _bad("duplicate_json_key")
        out[key] = val
    return out


def _json_int(text: str) -> int:
    # All admitted exact integer fields are <= MAX_INTEGER; bound conversion
    # even for numbers in an otherwise unsupported field.
    if len(text) > 20:
        _bad("json_integer_limit")
    return int(text)


def _json_float(text: str) -> float:
    f = float(text)
    if not math.isfinite(f):
        _bad("nonfinite_json")
    return f


def _no_constant(_: str) -> None:
    _bad("nonfinite_json")


def _bound_structure(data: bytes) -> None:
    depth = tokens = 0
    string = escaped = False
    for ch in data:
        if string:
            if escaped:
                escaped = False
            elif ch == 92:
                escaped = True
            elif ch == 34:
                string = False
            continue
        if ch == 34:
            string = True
            tokens += 1
        elif ch in (123, 91):
            depth += 1
            tokens += 1
            if depth > MAX_DEPTH:
                _bad("json_depth_limit")
        elif ch in (125, 93):
            depth -= 1
            if depth < 0:
                _bad("malformed_json")
        elif ch in (44, 58):
            tokens += 1
        if tokens > MAX_TOKENS:
            _bad("json_token_limit")
    if depth != 0 or string:
        _bad("malformed_json")


def _decoder() -> json.JSONDecoder:
    return json.JSONDecoder(object_pairs_hook=_pairs, parse_int=_json_int,
                            parse_float=_json_float, parse_constant=_no_constant)


def _load_capture(data: bytes) -> dict[str, Any]:
    _bound_structure(data)
    try:
        obj = _decoder().decode(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        _bad("malformed_json")
    return _object(obj, _TOP, "capture_fields")


def _binding(value: Any) -> Binding:
    b = _object(value, _BINDING, "binding_fields")
    return Binding(
        provider=_id(b["provider"]),
        harness_version=_id(b["harness_version"]),
        protocol_profile=_id(b["protocol_profile"]),
        platform=_id(b["platform"]),
        config_sha256=_digest(b["config_sha256"]),
        artifact_sha256=_digest(b["artifact_sha256"]),
        input_sha256=_digest(b["input_sha256"]),
        lifecycle_id=_id(b["lifecycle_id"]),
        session_id=_id(b["session_id"]),
        event_id=_id(b["event_id"]),
        hook_id=_id(b["hook_id"]),
        invocation_id=_id(b["invocation_id"]),
        event=_id(b["event"]),
        mode=_id(b["mode"]),
        on_failure=_id(b["on_failure"]),
        seq=_integer(b["seq"], 1),
    )


def _known_binding(binding: Binding) -> bool:
    return (binding.provider == PROVIDER and binding.harness_version == HARNESS_VERSION
            and binding.protocol_profile == PROTOCOL_PROFILE and binding.platform in PLATFORMS
            and binding.event in EVENTS and binding.mode in MODES
            and binding.on_failure in ON_FAILURE)


def _timing_process(timing: Any, process: Any) -> tuple[Timing, Process]:
    t = _object(timing, _TIMING, "timing_fields")
    p = _object(process, _PROCESS, "process_fields")
    start = _optional_integer(t["started_ms"])
    end = _optional_integer(t["ended_ms"])
    timeout = _integer(t["timeout_ms"], 1, MAX_TIMEOUT_MS)
    state = p["state"]
    if type(state) is not str or state not in PROCESS_STATES:
        _bad("invalid_process_state")
    exit_code = _optional_integer(p["exit_code"], 0, 255)
    if start is not None and end is not None and end < start:
        _bad("time_order")
    if state == "completed":
        if start is None or end is None or exit_code is None:
            _bad("completed_process_incomplete")
        if end - start > timeout:
            _bad("completion_after_timeout")
    elif exit_code is not None:
        _bad("unexpected_exit_code")
    elif state == "timeout":
        if start is None or end is None or end - start < timeout:
            _bad("timeout_timing")
    elif state == "pending":
        if end is not None:
            _bad("pending_timing")
    elif state == "cancelled":
        if start is None or end is None:
            _bad("cancelled_timing")
    elif state == "launch_error":
        # started_ms denotes process start, not the launch request. No child
        # process is claimed if launch failed.
        if start is not None or end is None:
            _bad("launch_error_timing")
    return Timing(start, end, timeout), Process(state, exit_code)


def _signal(text: str) -> Signal:
    # Reject escaped isolated surrogates from JSON; don't invent replacement
    # characters or normalize text. Hash the exact decoded UTF-8 signal.
    try:
        encoded = text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        _bad("invalid_signal_unicode")
    if len(encoded) > MAX_STREAM_BYTES:
        _bad("signal_size_limit")
    return Signal(_sha(encoded), len(encoded), len(text),
                  len(text.encode("utf-16-le", "strict")) // 2, bool(text.strip()))


def _stream(value: Any) -> tuple[Stream, bytes]:
    d = _object(value, _STREAM, "stream_fields")
    observed = _integer(d["observed_bytes"], 0, MAX_STREAM_BYTES)
    total = _optional_integer(d["total_bytes"], 0, MAX_TOTAL_STREAM_BYTES)
    truncated = d["truncated"]
    b64 = d["data_b64"]
    if type(truncated) is not bool or type(b64) is not str:
        _bad("invalid_stream_type")
    if len(b64) > 4 * ((MAX_STREAM_BYTES + 2) // 3):
        _bad("stream_size_limit")
    try:
        raw = base64.b64decode(b64, validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        _bad("invalid_base64")
    if base64.b64encode(raw).decode("ascii") != b64:
        _bad("noncanonical_base64")
    if len(raw) != observed:
        _bad("observed_stream_length_mismatch")
    if truncated:
        if total is not None and total <= observed:
            _bad("truncated_total_mismatch")
    elif total is None or total != observed:
        _bad("complete_stream_length_mismatch")
    signal = None
    if not truncated:
        try:
            signal = _signal(raw.decode("utf-8", "strict"))
        except UnicodeDecodeError:
            pass  # binary capture has digest, not a typed text signal
    return Stream(_sha(raw), observed, total, truncated, signal), raw


def _output_signal(value: Any) -> Signal:
    if type(value) is not str:
        _bad("invalid_signal_type")
    return _signal(value)


def _structured(value: dict[str, Any], event: str) -> Output:
    if value.keys() - _OUTPUT:
        return Output("unsupported")
    fields = set(value) - {"hookSpecificOutput"}
    name = None
    additional = system = reason = stop = None
    decision = permission = continue_flag = None
    try:
        if "hookSpecificOutput" in value:
            sub = value["hookSpecificOutput"]
            if type(sub) is not dict:
                return Output("malformed")
            if sub.keys() - _SPECIFIC:
                return Output("unsupported")
            if "hookEventName" not in sub or type(sub["hookEventName"]) is not str:
                return Output("malformed")
            name = sub["hookEventName"]
            if name != event:
                # Do not echo arbitrary unverified event strings.
                return Output("event_mismatch", name if name in EVENTS else None)
            fields.update("hookSpecificOutput." + k for k in sub)
            if "additionalContext" in sub:
                additional = _output_signal(sub["additionalContext"])
            if "permissionDecision" in sub:
                if type(sub["permissionDecision"]) is not str:
                    return Output("malformed")
                permission = sub["permissionDecision"]
                if permission not in ("allow", "deny", "ask"):
                    return Output("unsupported")
                if event != "PreToolUse":
                    return Output("unsupported")
            if event == "Stop":
                # This subset does not interpret hookSpecificOutput for Stop.
                return Output("unsupported")
        if "systemMessage" in value:
            system = _output_signal(value["systemMessage"])
        if "reason" in value:
            reason = _output_signal(value["reason"])
        if "stopReason" in value:
            stop = _output_signal(value["stopReason"])
        if "decision" in value:
            decision = value["decision"]
            if type(decision) is not str:
                return Output("malformed")
            if decision not in ("block", "approve"):
                return Output("unsupported")
        if "continue" in value:
            continue_flag = value["continue"]
            if type(continue_flag) is not bool:
                return Output("malformed")
    except _Invalid:
        return Output("malformed")
    # Exact closed typed subset, not a provider action or authorization.
    return Output("structured", name, additional, system, decision, permission,
                  continue_flag, reason, stop, tuple(sorted(fields)))


def _interpret(binding: Binding, process: Process, stdout: Stream,
               stderr: Stream, raw: bytes) -> Output:
    if process.state != "completed":
        return Output("unavailable")
    if stdout.truncated or stderr.truncated:
        return Output("capture_truncated")
    return _interpret_stdout(raw, binding.event)


def _interpret_stdout(raw: bytes, event: str) -> Output:
    """Parse selected stdout bytes, independently of any fixture identity."""
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return Output("malformed")
    if not text.strip():
        return Output("empty")
    trimmed = text.strip(_WS)
    if not trimmed.startswith("{"):
        # Ordinary text is not a JSON action. Mixed log + structured-looking
        # output is deliberately not treated as a single successful signal.
        if any(line.lstrip(_WS).startswith("{") for line in trimmed.splitlines()[1:]):
            return Output("malformed")
        return Output("plain")
    try:
        _bound_structure(trimmed.encode("utf-8", "strict"))
        decoder = _decoder()
        obj, end = decoder.raw_decode(trimmed)
        trailing = trimmed[end:].lstrip(_WS)
        if trailing:
            if trailing.startswith("{"):
                other, _ = decoder.raw_decode(trailing)
                if type(obj) is dict and type(other) is dict:
                    return Output("multiple")
            return Output("malformed")
        if type(obj) is not dict:
            return Output("malformed")
        return _structured(obj, event)
    except (_Invalid, UnicodeError, json.JSONDecodeError, RecursionError, OverflowError):
        return Output("malformed")


def parse_capture(data: bytes) -> CaptureResult:
    """Decode exact immutable, bounded synthetic bytes. No external I/O.

    The capture's embedded digests identify a selected configuration/artifact/
    input; this function does not authenticate or independently read them.
    The caller pins the exact capture SHA and reconciles external observations.
    Invalid envelopes expose no partial metadata. A supported valid capture
    can still contain failed process, lost/malformed signal, or no observation.
    """
    if type(data) is not bytes:
        return CaptureResult("invalid", "immutable_bytes_required", None, 0)
    n = len(data)
    if n > MAX_CAPTURE_BYTES:
        # No hashing or decoding unbounded data.
        return CaptureResult("invalid", "capture_size_limit", None, n)
    digest = _sha(data)
    try:
        obj = _load_capture(data)
        if type(obj["schema"]) is not str or obj["schema"] != SCHEMA:
            _bad("unsupported_capture_schema")
        if obj["simulated"] is not True:
            _bad("synthetic_capture_required")
        b = _binding(obj["binding"])
        t, p = _timing_process(obj["timing"], obj["process"])
        so, raw = _stream(obj["stdout"])
        se, _ = _stream(obj["stderr"])
        if p.state == "pending" and t.started_ms is None:
            # Registration-only placeholder: no child process or output yet.
            if (so.observed_bytes or se.observed_bytes or so.truncated or se.truncated
                    or so.total_bytes != 0 or se.total_bytes != 0):
                _bad("unstarted_process_has_output")
        if not _known_binding(b):
            return CaptureResult("unsupported", "unsupported_binding_profile", digest, n,
                                 b, t, p, so, se)
        out = _interpret(b, p, so, se, raw)
        return CaptureResult("valid", "synthetic_capture_decoded", digest, n,
                             b, t, p, so, se, out)
    except _Invalid as exc:
        return CaptureResult("invalid", str(exc), digest, n)
    except (ValueError, TypeError, OverflowError, RecursionError, UnicodeError):
        return CaptureResult("invalid", "malformed_capture", digest, n)
