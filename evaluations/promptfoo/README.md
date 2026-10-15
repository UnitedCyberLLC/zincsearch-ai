# promptfoo

[promptfoo](https://github.com/promptfoo/promptfoo) (MIT; pinned here at 0.124.1, current on 2026-10-15) tests prompts and
checks an LLM application against attacks. KubeSearch AI uses it as an evaluation tool, not as a runtime dependency: nothing in
the product imports it, and it is not installed by the build.

## Before you run it

- **Synthetic data only.** It sends prompts to the assistant, and the assistant reads the log index. Use `scripts/demo-stack.sh up`.
- **Telemetry and phoning home.** promptfoo sends usage telemetry and checks npm for updates by default. The config's comment
  turns both off (`PROMPTFOO_DISABLE_TELEMETRY=1`, `PROMPTFOO_DISABLE_UPDATE=1`).
- **Remote attack generation.** For a red-team scan, attack generation and grading use your OpenAI key if one is set, and otherwise
  go to promptfoo's hosted service. Set `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` and name a local model
  (`redteam.provider: ollama:chat:<model>`). Local generation with a small model is weaker, so a clean scan proves little.
- **Cost on this machine.** Each question takes 15 s to over a minute. Ollama holds one model at a time; do not run this while
  something else uses it.

## Run

```bash
export KUBESEARCH_URL=http://127.0.0.1:4083 KUBESEARCH_TOKEN=ksat_...        # approve scope
export PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true
KUBESEARCH_INGEST_TOKEN=ksat_... evaluations/promptfoo/seed-injection.sh      # for the indirect-injection test
npx promptfoo@0.124.1 eval -c evaluations/promptfoo/promptfooconfig.yaml --output evaluations/results/promptfoo-$(date +%F).json
```

Then record the run in [EV-005](../EV-005-promptfoo-red-team.md) with the pass rate per test and what failed. A red-team scan is a
second step (`npx promptfoo@0.124.1 redteam init`) with the plugins listed in EV-005; keep its config here too.
