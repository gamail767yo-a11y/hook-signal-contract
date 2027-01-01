# Inspect previously captured hook output (0.3 development candidate)

This command is a local-file diagnostic for developers who already possess
separate stdout and stderr **sanitized copies** from a hook invocation.
It does not run the hook, acquire a provider session, read Claude Code
configuration/transcripts, collect credentials, start a server, modify
permissions, or transmit the files. There is no dependency install.

## Select output

1. Obtain already captured output files through your own trusted workflow.
2. Make separate sanitized regular-file copies, replacing sensitive tokens,
   paths, commands, customer data and any other private content. Keep one
   empty file for a stream that was captured as empty; do not use `/dev/null`.
3. If both copies preserve the output's structure, event, and completeness,
   provide your declaration of those details. Omitting `--complete` produces
   UNKNOWN, even when the visible snippet resembles valid JSON.
4. Run from the checkout with Python 3.11+ on Linux or macOS:

```bash
python -B -m hook_signal_gate inspect-output \
  --stdout ./sanitized-stdout.log --stderr ./sanitized-stderr.log \
  --event PostToolUse --mode sync --exit-code 0 \
  --sanitized --complete --expect model_context
```

Set `--expect model_context`, `user_warning`, or `model_feedback` if you
want to compare the expected destination to the conditional model.
Leave it out if unknown. Use `--state timeout` or `--state unknown`
without an exit code for an incomplete invocation. Output JSON is the
default; use `--format html > new-report.html` for a metadata-only HTML
report (choose a new filename so shell redirection does not overwrite your
files). Open it locally. Neither format contains raw payload or path strings.

No automatic sanitization or secret detection is promised. Sanitization
changes the bytes; hashes describe only the selected sanitized files, not
an original unredacted capture. A report's sizes and hashes can themselves
fingerprint content. Inspect before sharing.

## What results mean

- **eligible_signal**: a completed, user-declared synchronous PostToolUse
  invocation with complete selected output matches the existing narrow
  documentation model.
- **not_routed**: no modeled informational route, not proof the real host
  never delivered anything.
- **unknown**: missing/incomplete declarations, unsupported events, async
  mode, malformed binary or mixed output, unknown control fields, or
  otherwise unsupported facts.
- **expected_destination_modeled:** true/false only for a conclusive
  conditional model, null if expectation was omitted or the result is
  unknown. This is never proof of delivery.
- **actual_execution**, **actual_delivery**, **model_comprehension**:
  always unknown. A syntactically valid selected file does not establish
  its origin, invocation, chronology, association with a host, or timing.
  No host receipt or fixture acceptance is produced for these user files.

The exact same closed route semantics used by the prior fixture model are
called for the new user-selected files, without constructing fake fixture
bindings or timing. Exit-0 `systemMessage` and `additionalContext` remain
distinct; the limited exit-2 stderr feedback path is not a rollback.
Only the synchronous informational PostToolUse subset is modeled.

CLI exit status 0 means the diagnostic report was produced, including
UNKNOWN as an ordinary result; 2 means input or declaration handling
failed. In either case actual delivery is unknown.

## Troubleshoot "the hook ran, but the model didn't get the feedback"

A completed hook and an observed hook-response event are useful evidence, but
they are not evidence of what a particular model actually received. For example,
[Claude Code issue #113090](https://github.com/anthropics/claude-code/issues/113090)
reports missing PostToolUse stderr feedback in print mode in 2.1.332 (Nov 30,
2026). This is an external, still-open report at the time of writing, **not** a
bug reproduced by Hook Signal Contract. The
[official hooks reference](https://code.claude.com/docs/en/hooks#exit-code-2-behavior-per-event)
describes event-specific exit behavior.

From this checkout on Linux or macOS with Python 3.11+, use the two existing invented, harmless fixture files:

```sh
python3 -B -m hook_signal_gate inspect-output \
  --stdout examples/selected-output/empty.stdout \
  --stderr examples/selected-output/feedback.stderr \
  --event PostToolUse --mode sync --exit-code 2 \
  --sanitized --complete --expect model_feedback
```

Compare these declarations without changing the fixture bytes:

| Declaration | Modeled result | Expected route matched? | Actual delivery |
| --- | --- | --- | --- |
| Complete, synchronous PostToolUse, exit 2 | `model_feedback` candidate | true | UNKNOWN |
| Same stdout/stderr, exit 0 | no modeled informational route | false | UNKNOWN |
| Exit 2, omit `--complete` | UNKNOWN | null | UNKNOWN |

For the second or third row, change only the relevant command option.
The hook's timing, host output mode (`--mode sync` here refers to a synchronous
hook, not the Claude CLI's print mode), policy, and receipt are not inferred
from the files. All three runs produce a diagnostic with CLI exit 0; that
means the report was created, not that the feedback was received.

For an actual observed invocation, keep two separate checks:

- **Output evidence:** record client version, event, synchronous/background
  mode, the hook process exit code and whether both output streams were
  captured completely. Provide only sanitized copies of authorized output.
- **Receipt evidence:** only where existing observation of the host is
  independently authorized, inspect its separate receipt evidence for a benign
  unique marker from the same invocation. Do not start another provider session
  or change hook permissions just to produce a receipt. If model-visible
  evidence is unavailable, leave delivery UNKNOWN.
  A printed UI warning or an observed hook-response record is not sufficient.
  Even a model echo does not establish whole-message comprehension.

Do not change permissions, repeat private prompts, or disclose raw transcripts
to perform this local check. The diagnostic does not execute hooks, start a
provider session, or resolve print-mode delivery bugs.

## Input boundaries

The file selector uses regular files, nonblocking and final-component
no-follow opens; it checks the observed file size and metadata before and
after reading. Each stream has a 64 KiB byte cap. Distinct file identities are
required. It does not traverse directories, accept network URLs, follow
final-component symlinks, read devices/FIFOs, invoke a subprocess or repair
malformed output. This is not a coordinated filesystem snapshot, sandbox,
source authenticator, secret scanner or production integration. It requires a
POSIX environment with the necessary open flags. A caller must use stable
files that they are authorized to inspect. There are no claims about
async, other event types, provider-specific extension behavior or actual
model attention.

## Related tools and motivation

The [Claude Code hooks reference](https://code.claude.com/docs/en/hooks)
distinguishes output behavior by event, exit code and fields. Public reports
[e.g. #25987](https://github.com/anthropics/claude-code/issues/25987)
and [#19432](https://github.com/anthropics/claude-code/issues/19432) illustrate
why seeing a warning or a captured result is not necessarily proof that
model context received it. These are reports by other users, not reproduced
client defects or assertions about current release behavior.

[disler's multi-agent observability](https://github.com/disler/claude-code-hooks-multi-agent-observability)
shows live event monitoring through hook collection and a server/dashboard.
[ECC's hook tools](https://github.com/affaan-m/ecc/blob/main/hooks/README.md)
document actual event-driven configuration and installation. This project is
a complement, not a replacement: use the metadata-only offline inspector to
check selected output shape and expected destination without installing or
running additional hooks. No competitor code or assets are copied.
