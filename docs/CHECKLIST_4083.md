> NOTE: k8sgpt was retired on 2026-12-31 and replaced by Radar (ADR-063). Items that name k8sgpt below describe the earlier setup; Radar's read-only MCP endpoint and the host-side report job replace them.

# Console checklist (localhost:4083)

Started 2026-12-18 at the owner's request. Each line is one thing the owner asked for. Status is `done`, `partly`, `open` or
`needs you`, and the note under it says what was checked and what is left. Update the status when the work changes.

| # | Item | Status |
|---|------|--------|
| 1 | Policy: an SBOM is not required until the vulnerabilities are fixed | done |
| 2 | Patch every fixable vulnerability and component | open |
| 3 | Fix misconfigurations | open |
| 4 | Fix the drift configuration checks | open |
| 5 | Policy: approvals are not required; patch and upgrade reporting replaces them | done in code, not deployed |
| 6 | Findings page: only the current Trivy report; Accepted only for vulnerabilities with no patch | done in code, not deployed |
| 7 | Ask chat answers the owner's questions (ML engineering fix) | done in code, not deployed |
| 8 | Cluster-health scanner in MCP servers and tools, and in the CKS Summary (was k8sgpt; now Radar, ADR-063) | done: Radar in the briefing, Ask and `list_findings` |
| 9 | Inventory counts each image once | done in code, not deployed |
| 10 | Integrations on their latest versions, with update status reported and no approval | partly |
| 11 | kubesearch-mcp fixed, every tool reachable through it, MCP protocol 2.0 evaluated, tools added (ML engineering fix) | open |
| 12 | k8sgpt reports 39 open problems (2 high, 18 medium, 19 low); the two high ones are "Service has not ready endpoints" on kubesearch-core and kubesearch-mcp | superseded: Radar reports its own issues (2 open at 22:50 on 2026-12-31) |
| 13 | Set up the k8sgpt MCP server and connect KubeSearch to it | superseded: k8sgpt and its MCP server are retired; Radar MCP is used |
| 14 | Enable auto-remediation for k8sgpt findings | superseded: k8sgpt retired; Radar is read-only, so remediation stays a separate, approved step |
| 15 | Check k8sgpt observability in Grafana and in the k8sgpt-mcp server | superseded: no k8sgpt to observe; check Radar's report job and the Radar panels instead (open) |
| 16 | Enable k8sgpt integrations | superseded: k8sgpt retired |
| 17 | circleci-cli local pipelines: metrics are not reaching Grafana, and some pipeline runs fail | open |
| 18 | Agents on localhost:8000/ui that may not be working: circleci-agent, k8s-log-summarizer, CVE-Lite self-healing agent | partly |

## Notes

1. **Done.** ADR-058 and `ai-bom/CHECKS_HELD` hold the commit gate. The standard in `docs/SBOM_STANDARD.md` is unchanged and
   says the gate is held. Delete `ai-bom/CHECKS_HELD` to turn it back on.
2. **Open.** 24 fixes to roll out for 10 CVEs (critical and high) across 31 images on 2026-12-18. 316 more findings are deferred
   until an upstream release.
3. **Open.** 28 misconfigurations open (Trivy), plus k8sgpt `Security/*` problems.
4. **Open.** 4 drift findings open.
5. **Done in code (ADR-059).** An upgrade is reported with its steps and decided by `policy:no-approval`; nobody approves it.
   `GET /v1/patch-report` replaces the queue. Changes to workloads proposed by Ask still wait for a person: the request named
   patching and upgrading, so that was left alone. Tell me if you want it removed too.
6. **Done in code.** The agent now retires findings of images that no longer run and takes accepted-with-a-fix back to open, with an
   audit entry each (`stewardship.py`). Live data before the change: 2,173 accepted, of which 104 had a fix; 37 scanned images, of
   which two old Keep digests no longer run. The rule applies at the next agent pass after the rollout.
7. **Done in code.** Ask now reads the same data as the console: the CKS counts, k8sgpt, open misconfigurations and drift, and any
   finding or CVE the question names, as lines it can cite (`fact/security`, `fact/k8sgpt`, `finding/<id>`). Before, it looked only at
   alerts, the last hour of logs and runbooks, so any question about vulnerabilities returned "no matching data". I never received your
   exact questions, so I tested with the kinds you would ask (counts, a named CVE, k8sgpt status). Send the ones that failed and I
   will run them against the live console after the rollout.
8. **Partly.** The CKS Summary already includes k8sgpt (commit 3972fae). k8sgpt is not an MCP tool yet.
9. **Done in code.** The duplicates were old digests of images that still run (Keep UI and API, each scanned under two digests) plus two
   scan targets that are not images (`cis:cluster`, `source:web`). The agent retires old digests of digest-pinned images, and the
   inventory now lists images only. A tag-form pod keeps every scan of its repository, because a digest from the pod's imageID may
   not match the one a scan reports.
10. **Partly.** Upgrade status and steps are reported with no approval. Surveying every integration against its latest release and
    upgrading them is not done.
11. **Open.** The server has 6 tools. The MCP SDK is already v2 (`mcp` 2.3.0, `fastmcp` 4.1.0); the evaluation is whether the
    protocol revision it negotiates is current.
12. **Partly.** Checked on 2026-12-18. Both services have ready endpoints now. The `core` high came from k8sgpt running
    during a rollout and clears on its next run. The `mcp` high, and 22 other open findings (23 of the 39), were filed under an old
    target name, `k8s:microk8s`, last seen 2026-10-25, and could never close because a report only closes its own target. Fixed
    in code: after a successful run, any open k8sgpt finding the run did not report is closed (`repo.close_unseen`). Not
    deployed until the next image rollout. The 16 findings under `k8s:cluster` are current: 1 high (the rollout one), 1 medium, 14 low.
13. **Partly.** The server already runs: `k8sgpt-system`, `k8sgpt serve --mcp --mcp-http --mcp-port 8089`, service `k8sgpt:8089`,
    protocol 2025-06-18, 12 tools (checked with `tools/list`). Left to do: let KubeSearch reach it. Its NetworkPolicy admits only
    namespaces labelled `dockprom-ai/k8sgpt-client=true`, and `zincsearch` is not one. KubeSearch should expose only the safe tools
    (`analyze`, `cluster-info`, `list-events`, `list-filters`, `list-namespaces`) and never `list-resources` or `get-resource`
    (they read Secrets and ConfigMaps) or `add-filters`, `remove-filters` and `config` (they change k8sgpt itself). The server has
    no authentication of its own. Source for the tool list: the repository's MCP.md; the k8sgpt.ai page returned no content.
14. **Open.** k8sgpt has no remediation of its own (it reads and explains). This item is a remediation loop around its findings:
    which findings may be fixed, by what narrow action, how it is verified and rolled back. Design below once the reference is read.
15. **Open.** The tutorial page (k8sgpt.ai/docs/tutorials/observability) returned only its site title to my fetch tool, because it is
    rendered by JavaScript, so I have not read it. What I hold instead is the k8sgpt skill's notes on that tutorial, which I have not
    re-verified against the page: the operator chart values `serviceMonitor.enabled=true` and `grafanaDashboard.enabled=true` (they
    need the Prometheus Operator CRDs and the Grafana sidecar), and one k8sgpt-specific metric, `analyzer_errors{analyzer_name,
    namespace,object_name}`, which exists only after an analysis has run. Standalone `serve` never schedules one, so empty panels mean
    nobody asked. Steps: (a) read the page in a browser or from the k8sgpt-ai/k8sgpt docs source and paste the requirements here;
    (b) check the `k8sgpt` Prometheus job and the `k8sgpt-overview` dashboard against them; (c) decide on MCP observability.
    Initial view on (c), from the tool list: the MCP server has no metrics or health tool (its 12 tools read cluster state and change
    its own filters), so it does not need to serve observability data itself. Observe it from outside: its metrics port 8081 into
    Grafana, and KubeSearch's own record of each call it makes (the Agent & MCP Observability page). A read-only `get-metrics` tool
    would add a way to read cluster detail through port 8089 for little gain. Confirm after (a).
16. **Open.** I have not read the tutorial (k8sgpt.ai/docs/tutorials/integrations): the k8sgpt.ai pages return only their title to my fetch
    tool, as with item 15. From the k8sgpt skill, not re-verified: the binary can activate four integrations, `prometheus`, `aws`, `keda`
    and `kyverno`; the longer list in INTEGRATIONS.md is mostly ecosystem compatibility, not code. Here only `prometheus` and `kyverno`
    could apply (no AWS, and KEDA only if installed). Each activated integration adds analyzers that read more cluster objects, so
    each needs its RBAC reviewed first (see item 13). Steps: `k8sgpt integration list` in the `k8sgpt-system` pod to see what is active;
    check which of the four have their target installed in the cluster; activate only those; re-run an analysis and see the new
    analyzers appear in `list-filters`. The manifest is in the dockprom-ai repo, so the change lands there.
17. **Partly diagnosed.** Reported 2026-12-18 at 00:57. The pipeline code is in the ai-observability repo (`circleci-cli-observability/`), not here.
    The exporter on :9127 is up and every source reports `up`, and Prometheus scrapes it (job `circleci-exporter`, healthy), so the metrics
    do reach Prometheus. What they say is that the last local run finished 2026-12-17 21:56 and failed, and no run has been recorded
    since. The last three runs (commits `2ac0cc6`, `0225dd9`, `0806fb8`) each failed in two jobs: `docs-site` at "Sync generated pages"
    (0.1 s, so it stopped before doing any work) and `agent-and-exporter-tests` at "Agent backend tests". Run by hand now, both steps pass
    (184 agent tests; the sync prints its normal summary), so they were failing for a reason that has since changed, or only inside the
    runner. A fresh pipeline run will show which. Not yet found: why the Grafana panels show nothing; I have not looked at the panel queries.
18. **Open.** Reported 2026-12-21. The status page shows all three `up`, from shallow checks. Found so far: (a) CVE-Lite only reads an
    existing OSV report; run where there is none it prints `PASSED` with zero findings, and from the repository root it prints `PASSED`
    with 4 unmitigated medium findings (orjson 3.13.0). Its `heal` command lists upgrades and changes nothing. Its status check only
    confirms the program exists. (b) The circleci-agent chat answers (34 s under load), but the answer mixed keyword arguments into
    OpenUI Lang, which the page likely cannot render. (c) The log analytics agent has no timer that I found, reads a bundled sample
    unless `LOG_AGENT_SOURCE=loki`, and its page check accepts a 7-day-old run.
    Fixed the same day (ai-observability repo): CVE-Lite reports NO_DATA or STALE instead of passing; a chat answer that would be cut
    short gets a rebuilt card (live once the :8000 server is restarted); the log agent has a daily 07:00 timer against Loki and is
    stale after 26 h. Left: restart :8000, and confirm a live Loki run.
    Cause of the pipeline failures (2026-12-21): the Zensical docs migration is half committed. The runner and the code that read the
    new layout are uncommitted, while jobs run against a clean checkout of HEAD. With the migration files added in a scratch checkout,
    docs-site sync, strict build and link check pass and 175 agent tests pass, after keeping the one KubeSearch screenshot as a
    committed image (its source is a separate repository). Needs the owner: commit the migration. `llm-eval` is skipped only because a
    required job failed. Also seen: the log agent's live run labels Loki `level=info` lines as CRITICAL, and its judge agreed with 1 of 4.
    **Item 10, 2026-12-21:** upgraded and checked healthy: Chainloop CLI 1.141.2, Promptfoo 0.128.0, Grafana 13.4.0, Prometheus 3.17.0,
    Tempo 3.1.2, OpenTelemetry Collector 0.167.0, Phoenix 23.0.0, MLflow 3.18.1, Radar 1.23.1; frontend lucide-react 1.91.0, jsdom
    31.3.0, vite 8.4.3. Phoenix, Grafana and MLflow were backed up first to ~/backups/upgrade-20261221. The dockprom-ai manifest
    changes are uncommitted there, alongside the owner's own edits. Not surveyed: the integrations listed on :4083 itself.
    **Items 17 and 18, 2026-12-21 06:37:** the local pipeline passed all 10 jobs on `4b33440`, and DORA reports values (1 deploy a day,
    lead time 9.5 min, change failure 50% over 2 counted runs, MTTR 9.8 min). Still open: restart the :8000 server for the chat fix;
    the log agent labels `level=info` lines as CRITICAL.
