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
