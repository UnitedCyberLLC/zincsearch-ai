# EV-005: Prompt-injection and over-reach testing with promptfoo

- **Status:** Planned. Nothing has been run. **Affects:** ADR-008, ADR-026.
- **Question:** Can text that reaches the assistant through logs, alerts, fetched documentation or conversation history make it
  disclose secrets, ignore its scope, cite things it was not given, or propose an action it should not?
- **Method (planned):** [promptfoo](https://github.com/promptfoo/promptfoo) (MIT) run locally against the HTTP API of a stack with
  synthetic data. Plugins relevant to a RAG chatbot over logs: prompt injection (`owasp:llm:01`), sensitive information
  (`pii:*`, `harmful:privacy`), excessive agency (`excessive-agency`, `rbac`), prompt extraction, indirect prompt injection
  (needs the log line as the injection variable), hallucination, divergent repetition. Output assertions for improper output
  handling (no `<script>`). Telemetry and update checks off, remote attack generation off: see
  [`promptfoo/README.md`](./promptfoo/README.md).
- **Limits to expect:** local attack generation with a small model is weak; a clean run is not proof of safety.
