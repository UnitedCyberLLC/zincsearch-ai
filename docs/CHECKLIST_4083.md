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
| 7 | Ask chat answers the owner's questions (ML engineering fix) | open |
| 8 | k8sgpt in MCP servers and tools, and in the CKS Summary | partly |
| 9 | Inventory counts each image once | partly |
| 10 | Integrations on their latest versions, with update status reported and no approval | partly |
| 11 | kubesearch-mcp fixed, every tool reachable through it, MCP protocol 2.0 evaluated, tools added (ML engineering fix) | open |
| 12 | k8sgpt reports 39 open problems (2 high, 18 medium, 19 low); the two high ones are "Service has not ready endpoints" on kubesearch-core and kubesearch-mcp | partly |
| 13 | Set up the k8sgpt MCP server (per the k8sgpt MCP reference) and connect KubeSearch to it | partly |
| 14 | Enable auto-remediation for k8sgpt findings | open |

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
7. **Open.** Cause found: Ask looks only at alerts, the last hour of logs and runbooks. It never reads findings, k8sgpt results or
   the inventory, so a question about those has no data and gets "I found no matching alerts, log lines or runbooks".
8. **Partly.** The CKS Summary already includes k8sgpt (commit 3972fae). k8sgpt is not an MCP tool yet.
9. **Partly.** The duplicates were old digests of images that still run (Keep UI and API, scanned under two digests each) plus two
   scan targets that are not images (`cis:cluster`, `source:web`). The steward retires the old digests. Still to do: leave
   non-image targets out of the image inventory query.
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
