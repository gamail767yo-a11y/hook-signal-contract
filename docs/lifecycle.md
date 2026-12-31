# Hook Signal Contract: explicit synthetic lifecycle chronology

Profile `synthetic-lifecycle-chronology-v1`. `Scope(binding: capture.Binding)`
binds the exact provider, version/profile/platform, selected config/artifact/input
SHA, session, lifecycle, event ID, hook, invocation, hook event, mode, failure
mode and positive hook invocation sequence. The *separate* lifecycle event
sequence begins at 1. All times are one explicit common virtual monotonic
millisecond timeline, not independent native clocks or wall-clock freshness.
No real hooks, shell, process control, provider, network, user data or approval.

`create(scope,created_ms,*,max_age_ms=30000,limits=Limits()) -> State`,
`record(state,Event(scope,sequence,observed_at_ms,kind,capture_sha256=None),
*,capture=CaptureResult|None) -> RecordResult(state,accepted,reason)`, and
`inspect(state,now_ms)->Inspection` are deterministic. Keep the returned state
(including inspection's advanced clock floor) for every subsequent operation.
A caller copying old immutable state, creating a separate branch/new process,
or fabricating a typed object has no global latest, durable replay fence or
source authentication. The coordinator/evidence layer must independently pin
selected immutable capture bytes and lifecycle declaration, use the reviewed
parser, and retain one current state within its selected run. No actual host
receipt is derived from this ledger.

Exact events: `registered`, `started`, `pending`, `deferred`, `completed`,
`timeout`, `cancelled`, `launch_error`, `unknown`, `session_closed`,
`host_observation_slot`. Registration and start are **explicit** observations;
we never synthesize them from process status alone. Captured process outcome
needs exact selected SHA, typed binding, matching process kind and start time,
end at or before observation (not before registration), same declared timeout,
strict bounded complete/partial stream metadata. The parser's valid or
unsupported structurally retained metadata can witness chronology; unsupported
profile cannot supply a current valid completion. A valid capture can contain
malformed/non-routable output: lifecycle does not interpret provider semantics.

- `registered` alone has no observed start or run. Registration-only pending
  capture may have no child, start/end absent and exact empty streams; report
  registered with pending bit, not started. Post-start pending/deferred is async,
  not completed. A complete capture advances only with explicit prior start.
- `ran` means exact completed process capture, regardless of exit code, not
  merely start. `emitted` means stdout **or stderr** bytes captured in that
  completed capture (including stderr-only exit0); not that the host routed
  them, that a warning reached a user/model, or that a decision was enforced.
  Stream channel/shape/typed signal hashes remain separate in capture metadata.
  Truncation is explicit, and unsupported or truncated completion is not current.
- A session closure fences further ordinary work. An exact completed capture
  observed late after closure, timeout, cancellation or unknown terminal may be
  retained as late historical observation, never current or a host-slot permit.
  Prior failed terminal is not rewritten as a successful run. Completion fields
  describe only an accepted on-time chronology, not late history. A duplicate
  completion cannot overwrite it. Historical closure flags/sequence retain their
  distinct meaning; a pre-close host slot remains a historical marker only.
- `host_observation_slot` is a separate explicit chronology marker after
  fresh nontruncated valid completed emission and before closure, **not a host
  receipt**. It binds only event sequence/time; an independent exact synthetic
  receipt must bind capture, signal, channel, scope and time. No slot on empty
  output, after closure, timeout, cancellation, stale, late or unsupported.
- Exact duplicate event/capture returns duplicate without any progress/freshness
  refresh. Foreign scope input cannot mutate current state; same-scope sequence
  gap/conflict, actual integer-clock rollback (including inspection), invalid
  transition or exhausted budget latches unknown HOLD, no guessed missing
  event. Malformed clock values expose no current view and are not treated as
  real timestamp observations; an existing fault is never overwritten. A later valid slot/scheduler observation cannot
  refresh the capture's completion time. Completion age is checked from the
  process end as well as its observation timestamp; stale never current. A time
  budget elapsed without explicit timeout does NOT manufacture a process timeout.

The inventory fingerprint is SHA-256 of compact ASCII JSON (sorted keys,
`separators=(',',':')`, `ensure_ascii=True`, `allow_nan=False`):
`{'schema':'hook-signal.lifecycle-inventory.v1','binding':asdict(scope.binding),
'created_ms':created_ms,'max_age_ms':max_age_ms,'limits':asdict(limits),
'events':[{'sequence':e.sequence,'observed_at_ms':e.observed_at_ms,'kind':e.kind,
'capture_sha256':e.capture_sha256} ...]}`. Exact typed event scopes must all
match. `lifecycle_fingerprint` binds declaration identity only (even a gap can
be a pinned declaration); replay independently validates chronology.

Default caps 64 events, 2 MiB total accepted capture envelope bytes, 300,000 ms
virtual span, 30,000 ms freshness. Hard ceilings 128/8 MiB/3,600,000 ms and age
300,000 ms. The complete bounded accepted history is replay-validated (at most
128 events) and no raw stream bytes are kept, only parser typed digests/lengths
and lifecycle metadata. Rejected foreign/duplicate inputs do not consume a
capture budget, accepted capture SHA reuse on a new event is rejected. No
claim of durable state, real time guarantees, process watchdog, host delivery,
real model comprehension or actual enforcement. Scope IDs/digests/history
are private metadata; the evidence/UI layer must redact public report fields.

Tests use original synthetic JSON capture bytes and the integrated exact
capture parser, not actual provider sessions. From the repository root:

```sh
python -B -m unittest discover -s tests -p 'test_lifecycle.py' -v
```

The full integrated verification is recorded in [release provenance](RELEASE_PROVENANCE.md).
