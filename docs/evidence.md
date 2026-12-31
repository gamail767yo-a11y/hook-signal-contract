# Hook Signal Contract — exact synthetic receipt evidence

**Offline fixture only.** This module never executes a hook, authorizes a
tool/command, treats stdout/stderr as an instruction, changes settings,
contacts a provider, or accesses live logs or accounts. Syntax and digests
bind the exact already-selected invented capture, profile, config/artifact/
input SHA declarations, lifecycle and typed route. They do not authenticate
the origin, actual host, owner, hook execution, actual model delivery,
enforcement or comprehension. The fixture uses a caller-supplied virtual clock.
Configuration/artifact/input digests are opaque fixture declarations, not
proof that real binaries or settings were inspected.

## Exact selection and lifecycle

The entry point calls the independently authored local parser
`hook_signal_gate.capture.parse_capture`, the exact documentation-modeled
`hook_signal_gate.policy.predict_signal`, and the independently authored
`hook_signal_gate.lifecycle` replay on the same pinned selected bytes. No
caller-provided prediction verdict or route label is accepted.

```python
from hook_signal_gate.evidence import EvidenceLedger

ledger = EvidenceLedger.from_selected(
    selected_capture_bytes,
    expected_capture_sha256=pinned_capture_sha256,
    expected_binding=selected_binding,
    lifecycle_events=selected_events,
    lifecycle_created_ms=900,
    expected_lifecycle_sha256=pinned_lifecycle_sha256,
    now_ms=1200,
    max_lifecycle_age_ms=5000,
    max_receipt_age_ms=200,
)
# No receipt => no observed claim.
before = ledger.inspect(now_ms=1200)
# Only if an independently selected, explicitly SHA-pinned host witness exists:
record = ledger.record_host_receipt(
    selected_host_receipt_bytes,
    expected_receipt_sha256=pinned_host_receipt_sha256,
    now_ms=1200,
)
after = ledger.inspect(now_ms=1200)
# public = ledger.public_report(now_ms=1200, alias_key=private_view_key)
```

Expected binding includes the exact provider/harness/profile/platform,
config/artifact/input digests, lifecycle/session/event/hook/invocation IDs,
event/mode/on_failure and exact positive sequence. The 2 MiB selection cap
does not override the narrower parser/stream caps. Malformed expected pins,
context, limits or excessive selection raise a closed input error; the
application must HOLD. Invalid, truncated, unsupported, foreign or
incomplete selected fixture evidence returns HOLD where structurally representable.
The `lifecycle_fingerprint` uses the watchdog's exact canonical shared-scope
inventory, including created time, lifecycle age and resource limits plus every
ordered event. Each supplied record explicitly carries the full selected
binding and foreign scope is rejected before canonicalization; no implicit
scope replacement. The ledger replays only the pinned selected capture.
Duplicate/gap/foreign/late/missing lifecycle events cannot authorize a
current observation. A previously observed completion may age out even
if other events were observed later. A closed session never becomes current.

Only this documented static subset is modeled: synchronous selected
PostToolUse for the exact fixture Claude Code profile/version, with completed
process, bounded complete streams, known deadline, accepted output shape and
exact typed channel. For exit 2, the reviewed empty stdout shape includes
complete strict UTF-8 whitespace-only stdout, not nonblank, binary, truncated
or mixed output. Additional context, user warning and exit-2 stderr
feedback are different possible routes, not an enforcement action. Async,
unmodeled event/version/control-field, malformed/multiple/unavailable/
truncated/oversized output cannot promote. The evidence layer independently
matches the policy's prospective signal to the exact parser-produced
channel metadata, not raw instructions or a caller-selected label. Emitted
means captured stdout or stderr bytes in an explicit completed observation;
it does not mean routed, read, understood or acted upon.

## Separate host observation receipt

A selected independent raw JSON artifact must use the exact schema
`hook-signal.host-receipt.v1`, with keys:

- schema, simulated (true), source_kind ("synthetic_host_observer"),
  receipt_id (distinct fixture ID), observation ("signal_observed");
- binding (full exact capture binding), capture_sha256, lifecycle_sha256;
- signal_sha256 (exact selected *channel message UTF-8 bytes* SHA-256),
  route ({source, destination, bytes, chars, utf16_units});
- witness_seq, observed_ms (exact explicit lifecycle host-observation slot).

The slot is a chronology marker only, **not a receipt**. It must follow the
actual completed capture observation, be fresh, and precede any closure.
The receipt sequence/time must match the slot exactly, strictly after
completion sequence and no earlier than completion/capture end timestamps.
The receipt independently pinned raw byte SHA is checked before strict
UTF-8 JSON parsing, duplicate keys/noninteger numbers rejected. Receipt
must match exactly one actual modeled route's source, destination, content
digest and lengths. A user-warning receipt does not establish model-context
or model-feedback delivery. If two routes were modeled, a single receipt
can describe one, never both. No receipt is produced from prediction at
evaluation time; fixture authors can create an independent witness from a
known invented signal and explicit observation slot. Even a correctly
formed same-scope receipt is a synthetic declaration, not proof of an
authentic or actually operating host.

The lifecycle freshness bound (up to 300,000 ms) and receipt age (up to
3,600,000 ms) are separate and both use the caller-pinned fixture selection.
Missing, malformed, stale, mismatched, out-of-order, after-close,
foreign or replayed receipt never passes. One receipt per in-memory selected
ledger, serialized by mutex. A duplicate attempt retires the current receipt
claim rather than counting again. Exact same selected fixture may be
independently reevaluated as the same historical fixture; this code is not
a durable anti-replay store, real trusted clock, authenticated host or
deployment boundary. A valid backward fixture clock retires the current
receipt view for that attempt (even when time returns to the old value);
malformed time queries do not mutate chronology or confer authority. Cross-session/lifecycle/capture/route receipt reuse
fails exact binding. The declared age/configuration are pinned by the
trusted caller, not an authenticated authority.

## Public result

`inspect` returns typed private `EvidenceResult` and a current selected
`HostReceipt` only on exact current fixture observation. `PASS` means one
current *synthetic receipt for the selected route* is matched. All other
cases HOLD. Neither is real delivery or model comprehension. Public JSON
`hook-signal.evidence-public.v1` includes only closed reason/status/state
labels, safe route classes/lengths, stage booleans, counts (observed 0/1),
and HMAC aliases for selected scope, capture, lifecycle, route, signal,
and current receipt. No raw IDs, digests, source contents, stdout, stderr,
instructions, credentials, paths or raw timestamps. Private 32–64-byte
alias key supplied by the caller, fresh per view unless deliberate
fixture-scoped stability is intended. Policy prediction remains separate
from host observation. `actual_delivery` and `model_comprehension` always
"unknown"; all authority, source/host authentication, enforcement and
live flags false.

## Test command

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m unittest discover -s tests -v
```

The isolated evidence tests use independently authored inert synthetic
captures and host receipt artifacts, no real provider. The reviewed parser,
policy and lifecycle modules are included in this integrated package,
so the fixture suite is directly runnable. Adversarial cases include false prediction,
wrong route/channel/digest/length and binding, missing slot/receipt,
stale receipt despite current lifecycle, closure, duplicate/concurrent
receipt, clock rollback, malformed/raw JSON, output truncation, unknown
profiles, chronology gaps and privacy. Actual host execution/delivery,
model comprehension, policy enforcement and production safety are not tested.
