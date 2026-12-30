# Contributing

- Run `make check` before proposing a change. Test targets never use cached
  results.
- Write the failing test first, and keep it.
- Tests use in-process fixtures or isolated network namespaces. No test may
  contact a host that the test did not create.
- All connections to targets go through `internal/transport`. The test in
  `internal/archtest` enforces this and the other package boundaries.
- Never add real addresses, host names, captures, databases or credentials.
  Test secrets are synthetic and say so.
- New dependencies need a reason, a licence compatible with GPL-3.0-only, and a
  pinned version.

## AI-assisted development

Netra is developed with substantial help from AI coding tools, working under
the direction of the repository owner. AI review and automated tests are not a
human security audit.
