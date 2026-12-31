# Hook Signal Contract — synthetic capture parser v0.1

Read-only `hook_signal_gate.capture.parse_capture(data: bytes)` is an offline
decoder for explicitly selected original synthetic captures, not an installed
hook finder, command runner, security control or witness of model reception.
It reads no files, real logs, environment, credentials, provider, network,
user config or executable command. No raw stdout/stderr/base64/prompt or
arbitrary output labels are returned. The caller must pin the exact capture
SHA and bind selected config/artifact/input SHA and IDs independently.
All embedded claims are synthetic fixture metadata, not authenticity.

## Exact envelope

A single UTF-8 JSON object, exact key sets at every level:
- `schema: "hook-signal.capture.v1"`, `simulated: true`.
- `binding`: provider, harness_version, protocol_profile, platform,
  config_sha256, artifact_sha256, input_sha256, lifecycle_id, session_id,
  event_id, hook_id, invocation_id, event, mode, on_failure, seq.
  Identity strings ASCII 1–96 chars matching
  `[A-Za-z0-9][A-Za-z0-9._:-]{0,95}`; exact lowercase SHA256
  64 hex chars. seq integer 1..2^53-1 (bool/float rejected).
  Supported synthetic interpretation profile only: provider `claude_code`,
  harness_version `2.1.358`, protocol_profile
  `claude-code-hooks-docs-2026-12-31-subset-v1`, platform linux/macos/windows,
  event PreToolUse/PostToolUse/SessionStart/Stop, mode sync/async, on_failure
  continue/block/default. This name pins a *documentation-derived subset*,
  not a calibrated assertion about an installed client version. An
  unfamiliar valid binding has status unsupported and no Output.
- `timing`: started_ms, ended_ms (nullable, integer 0..2^53-1),
  timeout_ms integer 1..3,600,000. No absolute clock/freshness asserted.
- `process`: state completed/timeout/launch_error/unknown/pending/cancelled,
  exit_code integer 0..255 for completed only, else null. Complete chronology
  required for completed/timeout/cancelled; completed elapsed <= timeout,
  timeout elapsed >= timeout, cancelled may end earlier. Launch error start
  null/end known (no child process start). Pending end null; if start null,
  registration-only, streams must be completely empty. Unknown times may be
  null but known ordered pairs cannot go backwards.
- `stdout`, `stderr` each exactly data_b64, observed_bytes, total_bytes,
  truncated. Canonical base64 of exact observed bytes; strict equality
  observed byte count; known total integer. Complete requires total == observed,
  truncated requires known total > observed or null (unknown).
  Never assert full output from a captured prefix or unknown size.

Bounded 256 KiB envelope, 64 KiB captured per stream, 16 MiB declared known
stream total, JSON depth 16/structural tokens 4096/integer token length 20.
Strict duplicate keys, nonfinite numbers (including exponent overflow),
UTF-8 and JSON syntax; immutable bytes only. Oversized/nonbytes return no
digest to bound work; all bounded bytes exact SHA256. Invalid envelope no
partial metadata; known unsupported binding keeps validated immutable metadata
but no interpretation. Valid means structurally decoded synthetic capture,
not successful hook or proof of a native event.

## Private result

Frozen dataclasses Binding, Timing, Process, Stream, Signal, Output,
CaptureResult; Stream SHA always exact captured bytes, counts, truncation;
Signal exists for complete strict UTF-8 including empty/blank (nonblank
false), sha256 exact UTF-8 string, bytes, Unicode codepoint chars and UTF-16
code units (documented host char caps require version-specific handling).
No replacement characters, no normalization. Truncated/binary stream has no
Signal. Raw bytes only local parser variables, never returned.

Output independently classifies emitted stdout shape when completed and both
streams complete: empty/plain/structured/malformed/multiple/event_mismatch/
unsupported/capture_truncated/unavailable. Pending/timeout/cancel/unknown/
launch-error output unavailable even if a prefix was captured. Unsupported
binding no Output. Multiple JSON objects, mixed logs/JSON, wrong event,
duplicate keys, nonfinite numbers, nested depth/size/type violations and
unknown structured fields have no usable typed message. Plain output that
is not a JSON object remains plain; mixed log + structured-looking later line
is conservatively malformed. Empty object is structured with no fields.

Exact allowlist for structured JSON root: hookSpecificOutput, systemMessage,
decision ("block"/legacy "approve"), reason, continue (bool), stopReason.
Nested hookSpecificOutput requires exact hookEventName matched to binding,
optional additionalContext and permissionDecision ("allow"/"deny"/"ask",
PreToolUse only). Stop nested output unsupported. All unknown fields,
unsupported shapes or action fields outside subset held; no updated input,
tool output, terminal escape, policy/permission mutation. Metadata
`present_fields` contains only sorted recognized field names. Typed decisions
are **observations**, never permission. Message digests/counts preserved,
including blank messages, but their text is not returned or followed.

## Protocol vs observation

Official documentation retrieved 2026-12-31:
[Claude Code hooks reference](https://code.claude.com/docs/en/hooks).
It specifies event-specific stdout/stderr/exit handling, hook event schema,
async constraints and output character limits. Policy module owns exact
modeled outcomes; parser does not claim delivery, denial, enforcement,
model understanding, permission, current host config or safe execution.
A 10,001-character complete message is *not* truncated capture; both raw
capture size and protocol-preview handling remain distinct. A separate exact
lifecycle ledger and independently selected host receipt are necessary even
to claim host-observed metadata, and may be unavailable. No actual hook
script, settings, client or model is called in this module.

Run original inert captures:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`.
