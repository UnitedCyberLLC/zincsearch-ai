# EV-001: Runbook retrieval

- **Status:** Measured, small set. **Affects:** ADR-005 (target recall@3 of at least 0.8).
- **Question:** Given a plain-language question, does the right runbook appear first, and in the top three?
- **Method:** 15 questions written by the maintainers, each with the one runbook that should answer it. Real `nomic-embed-text`
  embeddings, real pgvector (HNSW, cosine), chunked by heading. `services/tests/test_rag.py`, marked live.
- **Data:** the 11 runbooks in `docs/runbooks` and the 15 questions in the test. No customer text.
- **Result:** [`results/retrieval.json`](./results/retrieval.json): recall@1 15/15, recall@3 15/15.
- **Limits:** the questions were written by the people who wrote the runbooks, so wording overlaps; this is a smoke test, not a
  benchmark. Fetched distribution documentation (ADR-026) is not covered: add per-distribution questions (EV-004).

| Run | Date | Result |
|---|---|---|
| 1 | 2026-10-14 | 15/15 and 15/15 |
