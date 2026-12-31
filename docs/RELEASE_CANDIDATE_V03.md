# 0.3.0 development candidate verification

The candidate was made in a separate directory from the untouched published
v0.2.0 staging. Public GitHub blob identifiers matched the prior staged
README (85db40c92f0ddfad4012375ea7837a3eee82cd19),
CLI (b32fa33a84d8c6cfcd64dd5a6740e8b7da7ccf78),
capture parser (3a949933c15865f39d12e001ba374f86dd4f07e7),
and policy module (7b5a1c83a2f02db025f27acca9e0f0804db10bbf).

Linux local run: `python -B -m unittest discover -s tests -q`,
**130/130 passed**, including all 113 prior regressions plus 17 new
user-selected output tests. The new tests exercise both CLI formats,
exact sample-report reproduction, true/false/unknown expected destination,
truncation declaration, malformed/duplicate/binary/unsupported inputs,
missing/oversized/symlink/FIFO/hardlinked files, simulated read-time mutation,
and absence of payload/path leakage or executable report scripts.

Actual user entry point against included invented sanitized copies:
- warning JSON (exit 0): modeled user_warning, expected model_context false;
- context JSON (exit 0): modeled model_context, expected model_context true;
- stderr feedback (exit 2): modeled model_feedback, expectation true;
- missing completeness assertion: unknown, no expectation verdict.

Actual delivery, execution, receipt, comprehension and provider compatibility
remain unknown. The stream files are invented developer examples, not captured
from an actual client.

Headless browser launch was attempted locally but the configured Chromium
launcher references a missing executable. No actual Chrome visual result is
claimed for the new report; the prior v0.2 screenshot remains historical.
The new report is self-contained metadata HTML, with static layout and no
scripts or external assets; CLI generated output and exact reproducibility
are covered by the tests. Independent review is pending at this stage.
