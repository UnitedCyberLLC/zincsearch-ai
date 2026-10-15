# EV-004: Chatbot answers per distribution

- **Status:** **Not measured.** One real answer exists. **Affects:** ADR-023 (OpenUI), ADR-026 (distribution-aware answers).
- **Question:** For questions about logs, incidents and troubleshooting on MicroK8s, kind, minikube, Docker Desktop, K3s and
  upstream Kubernetes: is the answer schema-valid, are its citations real, is its advice supported by the fetched documentation,
  and does it decline out-of-scope questions?
- **What was run:** retrieval and detection against this host's MicroK8s (MicroK8s detected from node labels; its docs and the
  upstream docs returned for a kubelet-logs question); and live questions on a synthetic stack. First attempts failed with
  `UnexpectedModelBehavior` (the 3B model wrote citations in prose or the wrong field and filled `commands` instead); after the
  server learned to move exact citations to the right lists, one question on synthetic data returned a valid, cited answer in 26 s.
- **What that does not show:** a rate. One answer, one distribution, one question.
- **To do:** 20 or more scripted questions across the six distributions plus an out-of-scope one and a no-data one; report
  schema-valid rate, citation-valid rate, the share of commands that pass the read-only allowlist, and the share of advice
  traceable to a fetched page. Add a retrieval question set per distribution (recall@1, recall@3) beside EV-001.

| Run | Date | Result |
|---|---|---|
| 1 | 2026-10-15 | two validation failures, then one valid answer (26 s) |
