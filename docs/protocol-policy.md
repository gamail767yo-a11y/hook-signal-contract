# Hook Signal Contract — narrow documentation-modeled protocol

Offline synthetic fixtures only. This module never runs Claude Code, executes
a hook, reads actual logs/settings, opens a session transcript, modifies a
permission, sends an instruction, or asserts real hook registration,
execution, enforcement, message delivery, or model comprehension.

## Official source and exact scope

Primary source: [Claude Code Hooks reference](https://code.claude.com/docs/en/hooks)
(accessed 2026-12-31):

- [Exit code 0](https://code.claude.com/docs/en/hooks#exit-code-0) and
  [event-dependent exit code 2](https://code.claude.com/docs/en/hooks#exit-code-2-behavior-per-event):
  the informational result differs by hook event; a successful process's
  stderr isn't model context, and PostToolUse occurs after execution.
- [JSON output](https://code.claude.com/docs/en/hooks#json-output) and
  [Add context for Claude](https://code.claude.com/docs/en/hooks#add-context-for-claude):
  structured context and user-facing warning fields have distinct destinations;
  single-object output and bounded string size matter.
- [PostToolUse decision control](https://code.claude.com/docs/en/hooks#posttooluse-decision-control):
  feedback/context on a completed tool is not prevention of that tool.
- [How async hooks execute](https://code.claude.com/docs/en/hooks#how-async-hooks-execute):
  asynchronous results are subject to later conversation lifecycle/turns.

The source is current, unversioned documentation, not a versioned executable
compatibility or security test. The selected fixture profile is solely
`provider="claude_code", harness_version="2.1.358",
protocol_profile="claude-code-hooks-docs-2026-12-31-subset-v1"`. The version
is a declared synthetic label; **no actual version 2.1.358 client has been
run**. Supported route inference is only a synchronous PostToolUse command
hook within this narrow profile (Linux/macOS/Windows fixture labels).
Unknown version/profile/event, asynchronous or deferred work, pending,
cancelled, timeout and launch failure are UNKNOWN, not proof of missing
delivery. No claims about PreToolUse, SessionStart, Stop, other events,
HTTP/MCP/agent hooks or other clients. The profile deliberately does not
implement hook decisions, permissions, approval, output rewrites, control
or enforcement.

## Exact input and inference

`hook_signal_gate.policy.predict_signal(capture_bytes, *,
expected_binding, expected_capture_sha256)` requires exact immutable
serialized fixture bytes (bounded 256 KiB), independently selected expected
binding dict with all 16 exact fields (opaque lifecycle, session, event,
hook, invocation, provider, version/profile, platform, mode, failure mode,
sequence, config/artifact/input SHA), and exact lowercase SHA-256 pin.
`binding_fingerprint` validates canonical bounded field types and hashes
compact sorted ASCII JSON of the exact binding. Syntactically valid but
unsupported version/event/provider metadata may be bound to UNKNOWN;
they can never obtain modeled routes. These content pins are not source
authentication. No caller-supplied parser result/decision. Independently
authored bounded capture parser is called each time; exact result,
artifact bytes/digest, selected full binding, process status/timing and
both complete stream metadata are validated. Completed sync timing must be
known, ordered and within declared timeout. Malformed, duplicate/multiple
JSON, wrong event, unknown/control fields, truncation, mixed unsupported
output, nonfinite, binary/unusable/missing signal, oversize or non-modeled
exit codes cannot become positive signals.

The only modeled cases:

| Exact selected fixture | Prospective route |
| --- | --- |
| Sync PostToolUse, completed exit 0, empty/plain stdout and stderr warning | `not_routed` in this limited model; **not** a statement that a real host never delivered anything. |
| Completed exit 0, one exact allowed JSON object with `hookSpecificOutput.hookEventName="PostToolUse"` and nonblank `additionalContext` | `eligible_signal`, destination `model_context` (model-context candidate, not actual delivery/comprehension). |
| Completed exit 0, one exact allowed JSON object with nonblank top-level `systemMessage` | `eligible_signal`, destination `user_warning` (a distinct user-facing warning, **not** model context). |
| Both preceding allowed informational fields | Two distinct prospective routes, never a combined or ambiguously attributed receipt. |
| Completed exit 2, empty/whitespace-only stdout and nonblank strict UTF-8 stderr | `eligible_signal`, destination `model_feedback`. PostToolUse already occurred; no block/rollback/enforcement claim. |
| Empty/blank allowed signal, ordinary plain output, or empty object | `not_routed` in this limited model. |
| Everything outside the closed subset (including any decision, permission, continue, stop or other control/output fields; mixed exit 2 JSON; async) | `unknown`, no prospective route. |

For structured output we only allow the exact informational field inventory
`hookSpecificOutput.hookEventName`, `hookSpecificOutput.additionalContext`,
and `systemMessage`. Other fields and contradictory event metadata fail
closed. Model text fields must be captured completely as strict UTF-8 and
nonblank; per-signal limit 10,000 bytes and 10,000 UTF-16 units (a conservative
subset of documented string-length cap; no spill-to-file or preview logic).
Plain stdout is also conservatively bounded. Binary streams, truncation and
oversize cannot establish an eligible signal. Signal SHA-256 is of exact
decoded text UTF-8 bytes, with original byte/codepoint/UTF-16 lengths; no
semantic inspection or execution of signal content.

## Result and evidence boundary

Frozen private `ProtocolResult` has `status` (eligible_signal/not_routed/unknown),
a fixed reason code, selected capture/binding digest when valid, private exact
adapter binding/timing when available, closed capture/process/output-shape
metadata, and a tuple of frozen `ProspectiveSignal` rows
(source,destination,sha256,bytes,chars,utf16_units). The latter's
`signal_sha256` property aliases its exact digest. No raw signal text is
returned. Source names stdout_additional_context, stdout_system_message,
stderr_exit2; destination names model_context, user_warning, model_feedback.
All flags source_authenticated/action_authorized/enforcement_verified/
registration_observed/execution_observed are false (not an observation;
not a claim the event didn't happen); actual_delivery and
model_comprehension are always unknown. A structured warning is not
permission or evidence the model saw/followed it.

The result is a stateless prospective protocol model. It is not chronology,
an authenticated host receipt or a live event witness. For example, an
otherwise matching capture associated with a missing, duplicate, cancelled
or stale lifecycle may still be syntactically eligible here; an independent
lifecycle/receipt ledger must validate and refuse a synthetic observed claim.
Only separately pinned, exact matching synthetic host receipts with full
event/artifact/lifecycle/source/destination/digest/length/timing identity may
represent a synthetic host observation in that separate layer. A mere
projection never creates a receipt and never establishes actual model
comprehension. The host integration must control all selected bytes
and binding pins, dependencies and lifecycle claims; no durable history
or live authority in this module. Private binding metadata is not a
public report; the separate evidence/UI projection redacts raw identities.

## Verification

3 pure binding/shape tests and 12 actual frozen capture-parser integration
tests on original benign synthetic fixture bytes only, no hook invocations.
Exact metadata, permissions/control/malformed/nonfinite/duplicate JSON,
plain/stderr-only exit0, distinct user/model routes including both fields,
exit2 stderr-only feedback vs mixed, binary/truncation and size boundaries,
unknown profile/event/async/timeout/launch error, changed identity,
inert injection-shaped text digest only, parser failure and forged typed
metadata. **15/15 PASS**, zero skips. Tests also verify all authority/
comprehension/observation flags remain negative/unknown.

Independent parser exact dependency capture.py
48608aa26ee4f1545563ab825e10aebfc7684d7d93d7283a3cef0ca76132101b.
The integrated fixture inventory (fixtures.py SHA-256
544dad17d20f6f837f1eaf57f43dceb102cb52449304c4fce64778e42fae1108)
is included in this repository. The independent policy review passed;
the integrated test run is recorded in [release provenance](RELEASE_PROVENANCE.md).
