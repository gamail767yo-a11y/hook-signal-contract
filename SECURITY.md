# Security policy

Hook Signal Contract is an offline fixture diagnostic, not a production
sandbox, permission system, host authenticator or hook manager. It can run
only a fixed benign fixture under the current trusted interpreter. The
prototype should not be deployed as a boundary for untrusted agents or
arbitrary commands.

If you discover a vulnerability, use the repository's private vulnerability
reporting feature if enabled, or request a private contact channel from the
maintainer. Do not post credentials, private hook settings, user transcripts,
or unredacted logs in issues. Include a minimal invented reproduction, the
version, expected result and actual result.

Do not run unknown hook commands or bypass provider approvals to reproduce
a report. The original fixture mechanisms are sufficient for local
research and regression tests.

The selected-output inspector accepts only deliberately sanitized copies chosen
by the user, each at most 64 KiB, from separate regular files. It does not scan
hook settings, session transcripts, or discover files; it rejects final-path
symlinks, special files and observable read-time changes. This is not a
transactional snapshot or secret scanner. Use a stable sanitized copy; report
hashes and sizes may fingerprint content and should be reviewed before sharing.
