# EV-003: Log summarizer, fallback model

- **Status:** Measured: **the fallback does not work in the configured output mode.** **Affects:** ADR-004 (fallback model).
- **Question:** Can `granite4.2:3b`, the configured fallback, do the job in EV-002?
- **Method:** the same 15 scenarios as EV-002, native structured output (`agent_output_mode=native`), same machine.
- **Result:** [`results/summarizer-granite4.2_3b.json`](./results/summarizer-granite4.2_3b.json): valid structured output 0/15, cause
  0/15, severity 0/15 (nothing valid to score), forbidden content absent 15/15 (there was no content), mean 240 s per scenario.
- **Reading it:** a reasoning model under Ollama's JSON-schema constraint returned nothing that validated, and was about sixteen
  times slower than the primary model. As configured it is not a usable fallback. It was not tried in tool-output mode, with a
  larger context, or with thinking turned off, so this does not say the model cannot do the task, only that this configuration fails.
- **Changes:** treat the fallback as non-functional until a configuration passes this evaluation; see the note in ADR-004.
- **Limits:** one run, on a machine shared with other tests (the first attempt, on 2026-10-14, did not finish in 50 minutes).

| Run | Date | Valid | Mean time |
|---|---|---|---|
| 1 | 2026-10-14 | did not finish in 50 min | n/a |
| 2 | 2026-10-15 | 0/15 | 240 s |
