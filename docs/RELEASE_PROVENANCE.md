# Release verification — v0.2.0 source staging

The public source was selected from the independently reviewed local
diagnostic v0.2 archive SHA-256
`ff8a9f5d62ff5e5f9f3c08a35abc06b997150f46e61237ea785b9b2a1d2a8059`.
The public staging preserves all original runtime implementation and
tests; the package version string was updated to 0.2.0 and public-facing
documentation, MIT license, notices, CI and original demonstration
materials added. The earlier archive remains unchanged.

## Actual local verification

Cloud Linux, Python 3.12.16:

- `python -B -m unittest discover -s tests -q`: **113/113 PASS**.
- `python -B -m hook_signal_gate demo-capture --scenario all --output <fresh-directory>`:
  nine actual own Python fixture processes, each reaped and pipe handles
  closed. Three exact synthetic receipt matches; other six cases HOLD.
  The timeout own child had observed return code -9; truncation retained
  8,192 of 24,576 stdout bytes, stderr captured separately.
- `python -B -m hook_signal_gate demo --scenario modeled-context`:
  PREDICTED_ONLY, not host delivery.
- `fixture --scenario observed-synthetic`, then `verify` with the exact
  exported selected declaration digest/capture/receipt: OBSERVED_SYNTHETIC.

These are actual staged-source tests and an actual local benign fixture
run, not a remote GitHub Actions result. The included workflow repeats
checks on Linux and macOS; its remote status is not asserted.

The checked-in example is the exact earlier independent-reviewed,
redacted actual local run (elapsed timing naturally varies). Chrome
rendered this exact example at 1440, 390 and 320 viewport widths with
no overflow, JavaScript errors, or external page requests. The original
desktop and mobile screenshots are checked in; hashes are recorded in
[the example inventory](../examples/EXAMPLE_SHA256SUMS).

## Meaning of verification

Only the selected owned fixture process was actually run. Actual
Claude/Codex hook integration, source or host authentication, model
delivery/comprehension, permission enforcement and production safety
were not tested or established. No real settings, transcripts,
credentials, provider or user processes were accessed.
