---
version: 1
slug: "web-src-layouts-mainlayout-vue"
primary_target: "web/src/layouts/MainLayout.vue"
related_targets: ["web/src/views"]
---

# Surface: KubeSearch AI console (app shell + Overview, Alerts, Discover, Findings, Approvals)

Mode: Operate. Build path: code-led.

## Scope
The shell (top bar + left nav) and every console route. Overview is the landing route. The existing
Discover (search), Index, Template, User, Role, and Login views keep their behavior and are reskinned.

## Audience & task
A single operator or SOC analyst triaging Kubernetes incidents on an always-on second monitor:
what's wrong, the evidence, what the agent proposes, approve or reject. Hunt in raw logs when needed.

## Direction contract
THESIS: The category standard played straight: a lite Kibana / Security Onion SOC console. It
refuses bespoke world material; distinction comes from craft (an aligned 8 px grid, a real type
scale, severity colour discipline) and from evidence-linked AI summaries.
OWN-WORLD: Open Sans throughout, with a system monospace for log data. Dark by default (graphite
#14171C ground, #1B1F26 panels, #2A2F38 hairlines) with a light mode. One action blue is used only for actions and
selection: #4C9DFF in dark mode with #08182B ink, and #1F6FD1 in light mode with white ink
(both pass AA). A five-step severity scale (critical, high, medium, low, info)
appears only where severity is meant.
STORY: Overview tells the analyst in one look what changed in the window. Alerts lets them group,
filter, and open an alert. The detail drawer shows the AI summary with evidence keys, ATT&CK/ATLAS
tags, and the proposed action. Approvals records every decision; nothing disappears.
FIRST VIEWPORT: A 48 px top bar holds the product name, breadcrumbs, ⌘K search, the time-range
picker, the theme toggle, and the user menu. A 232 px left nav has Security (Overview, Alerts,
Findings, Approvals), Analytics (Discover), and Management groups. Overview has a KPI row of 5
stat panels with sparklines, a two-column row (AI briefing panel; alerts-by-severity stacked
histogram), and a bottom row (top alerting namespaces table; supply-chain summary; pending
approvals with a Review action).
ADAPTATION: Overview links each pending approval to Approvals instead of approving in line. An
L3 decision is taken only where the diff, scope, and reversibility are visible. The time-range
picker lives in the top bar as shared state that Discover inherits.
FORM: canon (the user took the standing exit after two rounds), seed f55d6d13.
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Unresolved
- Live APIs for alerts, findings, and approvals don't exist yet; views use clearly labelled synthetic data.
