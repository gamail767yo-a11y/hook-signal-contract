# Contributing

Contributions that preserve the distinction between actual local process
evidence, prospective protocol routing and synthetic receipt observation
are welcome.

1. Use Python 3.11+ in a separate checkout.
2. Run `python -B -m unittest discover -s tests -v`. Node.js is optional
   for deterministic dashboard DOM tests.
3. Add a closed original benign fixture or a synthetic malformed record
   for the behavior you change. Never use a user's real hook files,
   provider credentials, transcripts or external command as a fixture.
4. Keep exact typed bindings, bounded capture and monotonic chronology;
   malformed, unmodeled, foreign, stale or truncated evidence must not
   become a positive receipt.
5. Keep `demo-capture` restricted to verified own fixture bytes and the
   closed scenario enum. Do not add arbitrary command/PID/path inputs,
   external communications, real permission changes or agent launches.
6. Describe what was actually tested, including any OS or runtime
   limitation. Tests and documentation must not imply actual model
   delivery or comprehension.

Prefer small focused commits and tests that reproduce the issue.
Do not add generated caches, virtual environments, user data, secrets,
or raw external logs.
