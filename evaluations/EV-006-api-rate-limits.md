# EV-006: Rate limits for sign-in and the assistant

- **Status:** Planned. Nothing has been run. **Affects:** ADR-029 (API documentation), README known gaps.
- **Question:** What do `/api/login`, `/api/v1/ask` and ingest do under a burst, and which per-credential limits keep a
  legitimate client working while stopping password guessing and model exhaustion?
- **Method (planned):** against the demo stack, a controlled burst per endpoint and credential type (session, `read`, `approve`,
  `ingest`), recording status codes, latency and CPU; then a proposed limit per credential with `Retry-After` and `RateLimit-*`
  headers, and a test that a normal client is never blocked. No limit is enabled without that test.
- **Known today:** only the 64 MiB body limit and the notification retry limits exist; sign-in has no lockout.
