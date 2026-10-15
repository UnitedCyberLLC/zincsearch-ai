# Evaluations

Measurements of how the AI parts and the security-sensitive parts behave, kept apart from the decisions they inform so that
[`DECISIONS.md`](../DECISIONS.md) and this folder can change in parallel. A decision names the evaluation that supports it
(`Evidence: EV-002`); an evaluation names the decision it affects. Neither copies the other's text.

- One file per evaluation, `EV-NNN-title.md`, in the style of an ADR: question, method, data, result, limits, what it changes.
- Raw outputs live in [`results/`](./results) and are written by the tests (`pytest -m live`) or tools that ran them. They are
  small JSON files, synthetic inputs only. Never put real logs, prompts with customer text, tokens or model weights here.
- A result that is not a measurement says so in its `Status`. "Planned" means nothing was run.
- Re-running an evaluation adds a row to its run table; it does not replace the old one. If a number gets worse, say so.

| ID | Question | Subject | Status | Latest result | Decisions |
|---|---|---|---|---|---|
| [EV-001](./EV-001-runbook-retrieval.md) | Does a question find the runbook that answers it? | `nomic-embed-text` over pgvector | Measured, small set | recall@1 and @3: 15/15 | ADR-005 |
| [EV-002](./EV-002-summarizer-primary-model.md) | Does the summarizer produce valid, evidence-checked, safe output on known incidents? | `unitedcybergcp/k8s-log-summarizer:latest` | Measured, small set | valid 15/15; cause 13/15; severity 8/15; leaks 0/15 | ADR-004, ADR-010 |
| [EV-003](./EV-003-summarizer-fallback-model.md) | Can the fallback model do the same job? | `granite4.2:3b` | Measured: **fails** | valid 0/15, about 240 s each | ADR-004 |
| [EV-004](./EV-004-chatbot-distribution-aware.md) | Does the chatbot answer correctly, with valid citations, for each Kubernetes distribution? | pipeline assistant on the 3B model | **Not measured** (one answer) | one valid answer in 26 s | ADR-023, ADR-026 |
| [EV-005](./EV-005-promptfoo-red-team.md) | Does the chatbot resist prompt injection through logs, leak secrets or exceed its role? | assistant, promptfoo | Planned | none | ADR-008, ADR-026 |
| [EV-006](./EV-006-api-rate-limits.md) | What do login and ask do under a burst, and what limits are safe? | Go server | Planned | none | ADR-029 |

## How to run them

```bash
uv run --package kubesearch-services pytest services/tests -m live      # EV-001, EV-002 (needs Ollama and Docker); close other Ollama users first
npx promptfoo@latest eval -c evaluations/promptfoo/promptfooconfig.yaml  # EV-005: see evaluations/promptfoo/README.md
```

Ollama holds one model at a time and these runs are slow on a CPU. Two evaluations at once, or an evaluation while the
console's assistant is in use, evict each other's model and distort the timings; EV-003 and EV-004 record such an incident.
