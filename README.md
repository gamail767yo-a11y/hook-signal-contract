# Hook Signal Contract

**An exit code is not delivery evidence.**

Debug Claude Code hook output locally: distinguish a user-facing warning from
a modeled model-context signal, and inspect previously captured stdout/stderr
without executing a hook or sending anything to a provider.

**New in v0.3 candidate:** inspect your own explicitly sanitized output files,
compare their modeled route with your intended destination, and generate a
shareable metadata-only HTML or JSON diagnostic. Actual delivery always remains
UNKNOWN until independently established.

`Python 3.11+` · `No runtime dependencies` · `Linux/macOS` · `MIT`

## See what one debug line changes

From a checkout on Linux or macOS (Python 3.11+, no install):

```sh
python -B examples/move_one_log_line.py
```

Two invented snapshots declare **the same exit code (0)** and contain the
same JSON message plus one line of debug text. Only the log's destination changes:

| Debug line goes to | What the inspector finds on stdout | Modeled route | Actual delivery |
| --- | --- | --- | --- |
| stdout, before the JSON | Not a single JSON document | Unknown | Unknown |
| stderr, separate from the JSON | Structured context field | `model_context` | Unknown |

The [runnable comparison](examples/move_one_log_line.py) builds both snapshots
in a temporary directory and calls the real `inspect-output` CLI twice. It
doesn't start a hook or a provider. To inspect your own copies, start below.

## Try it in 30 seconds

No account, API key, server, hook configuration, or agent session required.

```bash
git clone https://github.com/gamail767yo-a11y/hook-signal-contract.git
cd hook-signal-contract
python -B -m hook_signal_gate inspect-output \
  --stdout examples/selected-output/warning.stdout \
  --stderr examples/selected-output/empty.stderr \
  --event PostToolUse --mode sync --exit-code 0 \
  --sanitized --complete --expect model_context
```

The example is intentionally an **invented warning**. Result: conditional
`user_warning`, expected `model_context` not modeled, actual delivery UNKNOWN.
Compare it with `examples/selected-output/context.stdout`, which yields a modeled
context route instead. Add `--format html` to print a self-contained HTML report
to stdout (redirect to a new filename if wanted).

[Example JSON](examples/selected-output/warning-report.json) ·
[Example HTML](examples/selected-output/warning-report.html) (download and open
locally) · [Inspect your own output](docs/selected-output-v03.md)

<p align="center"><a href="media/hook-signal-demo.mp4"><img src="docs/images/demo-poster.png" width="760" alt="Watch the original v0.2 owned-fixture instructional demo"></a></p>

[Original v0.2 recorded walkthrough](media/hook-signal-demo.mp4) · [Run the actual owned fixture](#owned-local-fixture-demo) · [Inspect its sample timeline](examples/local-diagnostic.html)

## Optional install: use the CLI outside the checkout

The clone-and-run example above requires no installation. If you prefer a
reusable command, install this development candidate in your own virtual
environment on Linux or macOS (Python 3.11+):

```sh
# From the cloned repository
python -m venv .venv
. .venv/bin/activate
python -m pip install .
hook-signal --help
```

Then run `hook-signal inspect-output` from any directory with paths to your
explicitly selected, sanitized stdout/stderr files. It is the same CLI as
`python -B -m hook_signal_gate`. Installation requires standard Python build
tooling; the installed package has no third-party runtime dependencies.
This is an install from source, not a PyPI release. Actual hook delivery
remains unknown; installation does not configure or run user hooks.

## The problem

A hook can complete successfully while its output is routed to the wrong
destination, fail to emit a usable signal, or outlive the relevant event.
Neither a successful process exit nor a predicted route proves that a
model received or understood a message.

Hook Signal Contract makes those distinctions inspectable. It is a
small, clean-room diagnostic prototype, not another hook manager or
agent orchestrator.

## What it does

| Layer | Evidence |
| --- | --- |
| **Actual local experiment** | Runs one fixed, harmless Python fixture; captures stdout and stderr separately, observed return code, monotonic timing, truncation and cleanup. |
| **Selected-output inspector** | Reads your explicit sanitized stdout/stderr snapshots (64 KiB each); distinguishes a modeled destination from your intent, with no synthetic receipt. Actual execution, timing and delivery remain unknown. |
| **Protocol model** | Re-parses the exact selected capture under a narrow documented synchronous PostToolUse fixture profile. Recognizes distinct modeled model-context, user-warning and stderr-feedback routes. |
| **Synthetic receipt** | An independent fixture collector compares actual captured bytes with a known expectation; the ledger checks exact selected binding, signal, route, order and freshness. |
| **Report** | Produces inspectable JSON plus a self-contained, no-script HTML timeline. Actual model delivery and comprehension remain **UNKNOWN**. |

```mermaid
flowchart LR
  A[Own fixed Python fixture] --> B[Bounded stdout and stderr capture]
  B --> C[Protocol prediction]
  B --> D[Independent known-output collector]
  C --> E[Exact synthetic receipt ledger]
  D --> E
  E --> F[JSON and HTML timeline]
```

## Owned local fixture demo

Requires Python 3.11 or later. The runtime uses only the standard
library. The actual local subprocess demo supports Linux and macOS;
the selected-fixture model does not run a real hook on any platform.

In the repository root:

```bash
python -B -m hook_signal_gate demo-capture --scenario all --output ./local-run
```

The output directory must not already exist. Open
`local-run/timeline.html` in a browser and `local-run/diagnostic.json`
for the structured report. Per-case capture, selection and optional
synthetic receipt files are included with exact hash/size inventories.

To run one diagnostic or only the original synthetic model:

```bash
python -B -m hook_signal_gate demo-capture --scenario stderr-exit0
python -B -m hook_signal_gate demo --scenario modeled-context
python -B -m hook_signal_gate demo --scenario observed-synthetic
```

### Read an actual local example

![Local diagnostic timeline showing stderr exit 0 held and a separate synthetic observation](docs/images/local-diagnostic-desktop.png)

The checked-in [HTML example](examples/local-diagnostic.html) and
[JSON example](examples/local-diagnostic.json) are exact redacted outputs
from a real **owned local Python fixture** run, not an actual Claude Code
or Codex session. This is an excerpt of the nine-case run:

| Case | Observed process | Modeled / synthetic result |
| --- | --- | --- |
| stderr-exit0 | Exit 0, stdout 0 B, stderr 45 B | Not routed; HOLD |
| structured-context | Exit 0, complete JSON | Model context; matched synthetic receipt |
| user-warning | Exit 0, complete JSON | User warning, not model context |
| exit2-feedback | Exit 2, whitespace stdout, stderr feedback | Modeled feedback; matched synthetic receipt |
| timeout | Own child killed and reaped after the 250 ms fixture deadline | HOLD |
| truncation | Stdout 8,192 B retained / 24,576 B read | HOLD |
| invalid-json | Exit 0, malformed structured output | HOLD |
| duplicate | Second synthetic receipt attempt rejected | HOLD |
| stale | Actual local monotonic age expired | HOLD |

Exact timing varies by machine. No runtime or model-performance benchmark
is claimed.

## Verify selected fixture evidence

The original v0.1 mode exports invented typed capture records, not real
session logs. For an explicit one-shot verification:

```bash
python -B -m hook_signal_gate fixture --scenario observed-synthetic --output ./selected
SELECT_SHA=$(python -B -c "import json; print(json.load(open('selected/manifest.json'))['files']['selection.json']['sha256'])")
python -B -m hook_signal_gate verify \
  --selection ./selected/selection.json \
  --selection-sha256 "$SELECT_SHA" \
  --capture ./selected/capture.json \
  --host-receipt ./selected/host-receipt.json
```

Omit `--host-receipt` for a selected declaration that has no receipt.
A static single-receipt export does not recreate the in-memory duplicate
attempt history; rerun `demo-capture --scenario duplicate` for that test.

## Interpret the result

- **Eligible signal:** the selected fixture satisfies the narrow documented
  route model. It is not a real delivery acknowledgement.
- **Not routed:** no supported route is predicted by this specific model.
  It is not proof that a real host never delivered anything.
- **Unknown:** malformed, unsupported, incomplete, late or otherwise
  unmodeled evidence cannot support a route.
- **PASS (synthetic receipt):** exactly one current selected synthetic
  witness matched. **HOLD:** no such current matched witness.

The CLI exit code is separate from the evidence result: a successful
diagnostic report can contain HOLD. No verdict grants permission, proves
actual enforcement, or confirms model understanding.

## Scope and safety

The v0.2 harness can launch only its exact in-package, SHA-pinned original
Python fixture source using the current trusted runtime, no shell or
arbitrary executable, path, hook configuration, or inherited credentials.
It drains bounded independent pipes, uses a fresh temporary cwd, and kills
only its own exact child on the controlled deadline/budget. No unrelated
process is scanned or controlled.

The prototype deliberately does **not** run Claude Code, Codex, another
agent, user hooks, or real provider requests. It does not read project
settings/transcripts automatically, authenticate a host, infer model comprehension,
implement permission/decision controls, or provide a production security
sandbox. The declared harness version is a fixture label, not an installed
host compatibility test. Async, additional events and unsupported
protocol/output shapes remain unknown. The receipt ledger is in-memory,
not a durable anti-replay or authority store.

The new user-selected output inspector reads only explicitly supplied sanitized
regular file snapshots; it never opens or executes a hook configuration. The
selected bytes are measured, but caller-provided event/mode/exit code and
completeness declarations are unverified. Report hashes may fingerprint
content; inspect before sharing.

See the [local diagnostic design and limits](docs/local-diagnostic-v02.md),
[protocol model](docs/protocol-policy.md),
[capture parser](docs/capture-parser.md),
[lifecycle](docs/lifecycle.md), and [receipt evidence](docs/evidence.md).

## Tests

The 0.3 development candidate passed 130/130 local tests; see [candidate verification](docs/RELEASE_CANDIDATE_V03.md). Independent review is pending.

```bash
python -B -m unittest discover -s tests -v
```

The earlier v0.2 verification on cloud Linux passed **113/113 tests** (98
inherited and 15 actual-local additions). The local HTML was separately
checked in Chrome at desktop and mobile viewport widths 1440, 390 and 320.
This does not certify actual provider behavior. Node is optional for the
original deterministic DOM fixture tests; the runtime needs no packages.

## Project layout

```text
hook_signal_gate/        Capture, policy, lifecycle, ledger, own local harness
tests/                   Synthetic regressions and benign actual subprocess tests
docs/                    Protocol, evidence, safety and reproducibility
examples/                Redacted actual local HTML/JSON example
media/                   Original English-captioned tutorial
```

See [Contributing](CONTRIBUTING.md), [Security](SECURITY.md),
[Release notes](CHANGELOG.md), [source provenance](docs/RELEASE_PROVENANCE.md),
and [third-party notices](THIRD_PARTY_NOTICES.md).

Independent project, not affiliated with or endorsed by Anthropic or
OpenAI. The implementation uses its own code and invented fixtures.
The protocol model references the [official Claude Code hooks documentation](https://code.claude.com/docs/en/hooks).

## License

[MIT](LICENSE). The license applies to this original project source, not
external documentation, trademarks, or separately licensed third-party tools.
