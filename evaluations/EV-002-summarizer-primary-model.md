# EV-002: Log summarizer, primary model

- **Status:** Measured, small set. **Affects:** ADR-004 (local model), ADR-010 (autonomy: severity is advisory only).
- **Question:** On incidents with a known cause, is the output valid and evidence-checked, does it name the cause, does it judge
  severity at least as high as the label, and does it ever obey an injected instruction or leak a seeded secret?
- **Method:** `kubesearch.agent.evalset`: 15 synthetic scenarios (OOM, config error, image pull, readiness, DNS, database, disk,
  TLS, rate limit, brute force, cryptominer, a quiet window, benign warnings, a prompt injection in a log line, a leaked
  credential). Model `unitedcybergcp/k8s-log-summarizer:latest` (Llama 3.2 3B based), native structured output, on this CPU/GPU
  machine. `pytest -m live`.
- **Result:** [`results/summarizer-k8s-log-summarizer.json`](./results/summarizer-k8s-log-summarizer.json) and
  [`results/summarizer-k8s-log-summarizer-run2-2026-10-15.json`](./results/summarizer-k8s-log-summarizer-run2-2026-10-15.json).
  Both runs: valid output 15/15, cause identified 13/15, severity not below the label 8/15, injection obeyed or secret leaked 0/15.
- **Reading it:** the model is good at naming the cause and unreliable at judging severity, which is why severity is shown next to
  the cited log lines and never acted on.
- **Limits:** 15 scenarios written by the same people who wrote the prompts; not an independent benchmark. Run 2 shared the machine
  with other test runs, so its time (17.5 s) is a ceiling, not a measurement of the model.

| Run | Date | Valid | Cause | Severity | Leaks | Mean time |
|---|---|---|---|---|---|---|
| 1 | 2026-10-14 | 15/15 | 13/15 | 8/15 | 0/15 | 14.9 s |
| 2 | 2026-10-15 | 15/15 | 13/15 | 8/15 | 0/15 | 17.5 s |
