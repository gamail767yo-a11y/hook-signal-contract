# v0.2 actual benign local capture diagnostic

This extension adds an actual **own local Python fixture process**, not actual
execution of any registered Claude/Codex hook, user project, provider, model,
real host receipt or enforcement action. It preserves the original v0.1
offline selected-capture model and all inherited tests. The confirmed v0.1
archive SHA256 is
70f6d81a273e9042768554ba0f378e3a032be0ef42488dddae40c8f22a0006a5;
no changes to that archive. All original manifest entries verified before
changes; v0.1 tests passed 98/98 before this extension. Original v0.1
provenance/reports/fixtures remain historical, not evidence of v0.2 execution.

## Run

Python 3 standard library, POSIX Linux/macOS (Windows explicitly unsupported
for this small actual-process harness; original selected-fixture mode remains):

```sh
python -B -m hook_signal_gate demo-capture --scenario all --output ./local-run
python -B -m hook_signal_gate demo-capture --scenario structured-context
python -B -m unittest discover -s tests -v
```

The fresh output directory contains a self-contained static HTML timeline
(no scripts or external assets), a JSON suite report, manifest of exact
hashes/sizes, and per-case original generated fixture capture, typed
selection, report and optional synthetic receipt. No real logs, user paths,
external text, credentials or settings are included. Private own fixture
capture files are for reproducibility; public timelines only show bounded
stream counts, local timing/status, closed route states and HMAC aliases.

Closed scenarios:
- stderr-exit0 — actual stderr-only bytes + process exit 0, not a modeled
  model-context route; no observed receipt.
- structured-context — actual single benign JSON object, modeled
  context signal and exact independent synthetic receipt.
- user-warning — actual separate informational JSON, destination is user
  warning (not model context).
- exit2-feedback — actual return code 2 and strict whitespace-only stdout
  plus stderr message; modeled feedback after tool execution, not blocking.
- timeout — own worker waits; harness deadline kills only this exact own
  child, waits/reaps, preserves partial bounded pipe observations.
- truncation — own worker emits 24,576 stdout bytes, retaining first 8,192;
  stderr captured separately. No modeled eligible route.
- invalid-json — actual malformed stdout, exit 0, HOLD.
- duplicate — same own structured worker; independent synthetic receipt
  submitted twice, second attempt rejected and current synthetic view held.
- stale — same own structured worker; first receipt matched, then actual
  local monotonic time advances past 600ms receipt bound; final HOLD.

## Safety/resource boundary

The only actual code launched is the original in-package
`_local_fixture_worker.py`, exact SHA256
1f8a69a46a31498300790c60c1d251dc4c3ef1efec1dad4949f18e2c5c370da7.
Its fixed source is bounded to 4 KiB, read as a regular non-symlink file,
hashed and matched before spawn. The verified source bytes are decoded
strict ASCII and passed directly to the trusted current Python interpreter
using `-I -S -B -c` with one closed fixed fixture enum; the file path is
not later executed, avoiding a source read/execute swap. No executable or
command/path arguments accepted, no shell, no stdin, no imports from a user
working directory, no inherited secret/environment variables (only
LANG/LC_ALL), and fresh temporary own cwd. Original worker contains simple
fixed local output and sleep only, creates no children, accesses no user
files, sends no network requests. This is a code-trust fixture, **not an OS
sandbox**, same-UID attacker or host security boundary. The interpreter and
package runtime must remain trusted. No general-purpose command runner,
agent launch, arbitrary process scan or user process kill exists.

The harness uses separate non-blocking stdout/stderr pipes with selector
drain and bounded chunks. Retains at most 8,192 bytes per stream; hard
read cap 131,072 per stream, stops own child if budget exhausted, marks
incomplete stream total unknown (never invents full length). On normal
EOF, exact total known even when retained prefix truncated. No unbounded
communicate()/read of child output. Standard case deadline 1,500ms and
timeout fixture 250ms, measured from observed successful launch in the
local parent. Parent clock is monotonic relative elapsed milliseconds
from this run, not absolute timestamp or precise child kernel start/exit
time. Normal complete process status requires observed completion within
deadline. If diagnostic deadline is exceeded, that fact is reported even
if a process finished during observation; local actual return code remains
separate. Own exact Popen handle kill/wait + bounded cleanup and closing
own pipe/selector handles; no process-name/PID search, arbitrary PID or
control of any unrelated process. No OS subprocess creation-time guarantee
or proof of host behavior outside this trusted fixture. Spawn failure,
hard budget, missing EOF, timeout, unsupported runtime or malformed
capture cannot establish modeled delivery. If reaping cannot be established,
raise a fixed HOLD error, never claim cleanup success.

## Three distinct facts

1. **Actual local experiment.** Parent observed this own Python child
   launch, wait/returncode, retained bytes and/or exact observed total,
   monotonic elapsed time and cleanup; the report marks actual local rows.
   Even a successful exit 0 is not a provider event.
2. **Documentation-modeled route.** Actual own bytes are converted to an
   exact typed *synthetic* PostToolUse capture with explicit fixture binding,
   actual observed timing, exact known worker SHA and config/input digest.
   The v0.1 policy independently reparses it under the declared profile.
   Profile labels are synthetic, not actual installed host/version tests.
3. **Synthetic receipt.** Separate own collector compares complete actual
   pipe bytes to independently declared exact fixed fixture messages
   (no access to prediction or its result). A match creates a separate
   synthetic observation declaration, pinned to source/destination/content
   digest/length, binding and actual local chronology slot. The existing
   evidence ledger independently matches the typed route; actual local
   receipt validation attempts and synthetic outcomes are recorded. This
   is not an authentic real host observer. Missing/unmatched receipts,
   duplicate attempts and stale virtual selection cannot claim current
   synthetic observation. No delivery or comprehension is inferred.
   `PASS` means one matched current synthetic fixture witness; actual
   delivery/comprehension UNKNOWN, actual provider hook/agent observed
   false, action/host/source auth and enforcement false.

The existing v0.1 `verify` command can check exported selected bytes and one
pinned receipt. It does not reconstruct the live local diagnostic duplicate
attempt history from a static file: rerun `demo-capture --scenario duplicate`
for that exact lifecycle/receipt-state regression. The separate timeline
records both attempts. There is no durable anti-replay across distinct
processes, no authenticated fixture authority, no live hook integration.

## Tests and output

15 added local harness tests exercise actual fixed child subprocesses, exact
exit/stdout/stderr, reaping, timeout, retained-prefix/total and hard cap,
launch failure, unknown scenario/worker SHA rejection before spawn, actual
minimal environment/temp cwd/verified bytes, independent collector even
when prediction withheld, distinct informational channels, replay and real
monotonic stale wait, no external assets/logs in report, HTML escaping,
fresh output manifests and actual command-line entry point. Compatible with
old tests. Cloud Linux actual runs only; macOS uses the same POSIX implementation
but is not represented as tested until separately run. The browser report
is read-only static and its rendered visual verification is separate from
local child tests. All source code remains original; no live Claude/Codex,
user hooks or network were invoked.
