# Hook Signal Contract

**An exit code is not delivery evidence.**

A developer diagnostic that separates actual local process output, documented hook routing, and a separately matched synthetic observation.

`Python standard library` · `v0.2.0` · `Offline fixture` · `MIT`

<p align="center"><a href="media/hook-signal-demo.mp4"><img src="docs/images/demo-poster.png" width="760" alt="Watch the Hook Signal Contract instructional demo"></a></p>

[▶ Watch the narrated walkthrough](media/hook-signal-demo.mp4) · [Run the diagnostic](#quick-start) · [Inspect a sample timeline](examples/local-diagnostic.html)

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

## Quick start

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
settings/transcripts, authenticate a host, infer model comprehension,
implement permission/decision controls, or provide a production security
sandbox. The declared harness version is a fixture label, not an installed
host compatibility test. Async, additional events and unsupported
protocol/output shapes remain unknown. The receipt ledger is in-memory,
not a durable anti-replay or authority store.

See the [local diagnostic design and limits](docs/local-diagnostic-v02.md),
[protocol model](docs/protocol-policy.md),
[capture parser](docs/capture-parser.md),
[lifecycle](docs/lifecycle.md), and [receipt evidence](docs/evidence.md).

## Tests

```bash
python -B -m unittest discover -s tests -v
```

The v0.2 verification on cloud Linux passed **113/113 tests** (98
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
