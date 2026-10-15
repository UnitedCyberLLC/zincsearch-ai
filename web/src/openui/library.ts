import { createLibrary, defineComponent } from "@openuidev/lang-core";
import * as z from "zod/v4";
import { KsButton, KsCallout, KsCommands, KsEvidence, KsFollowups, KsHeading, KsLogTable, KsProposal, KsSearchLink, KsSources, KsSteps, KsText } from "./components";

// The argument order here is the positional order in OpenUI Lang: Callout("warning", "Title", "Text").

const Heading = defineComponent({ name: "Heading", description: "A short section title.", props: z.object({ text: z.string() }), component: KsHeading });
const Text = defineComponent({ name: "Text", description: "A paragraph of plain text. No markdown or HTML.", props: z.object({ text: z.string() }), component: KsText });
const Callout = defineComponent({
  name: "Callout",
  description: "A highlighted note. tone is info, warning, critical or ok.",
  props: z.object({ tone: z.enum(["info", "warning", "critical", "ok"]), title: z.string(), text: z.string() }),
  component: KsCallout,
});
const Steps = defineComponent({ name: "Steps", description: "Ordered things to check next, one short sentence each.", props: z.object({ items: z.array(z.string()) }), component: KsSteps });
const Evidence = defineComponent({
  name: "Evidence",
  description: "Evidence keys of the log lines an answer rests on, copied exactly from the data (for example k8s-logs/abc123).",
  props: z.object({ keys: z.array(z.string()) }),
  component: KsEvidence,
});
const Commands = defineComponent({
  name: "Commands",
  description: "Read-only commands the person can run themselves (kubectl get, describe, logs; microk8s inspect; minikube logs). Never anything that changes the cluster.",
  props: z.object({ commands: z.array(z.string()) }),
  component: KsCommands,
});
const Sources = defineComponent({
  name: "Sources",
  description: "Documentation pages used: parallel lists of titles, URLs and licences.",
  props: z.object({ titles: z.array(z.string()), urls: z.array(z.string()), licenses: z.array(z.string()) }),
  component: KsSources,
});
const Proposal = defineComponent({ name: "Proposal", description: "A remediation request already recorded for a person to approve. id is the approval id.", props: z.object({ id: z.number() }), component: KsProposal });
const Button = defineComponent({
  name: "Button",
  description: "A button that runs an action. Use @ToAssistant(\"question\") to ask the assistant a follow-up, or @OpenUrl(\"/search?q=...\") to open one of this app's own pages.",
  props: z.object({ label: z.string(), action: z.any() }),
  component: KsButton,
});
const Followups = defineComponent({ name: "Followups", description: "Up to four suggested next questions; clicking one sends it as the user's next message.", props: z.object({ items: z.array(z.string()) }), component: KsFollowups });
const LogTable = defineComponent({
  name: "LogTable",
  description: "Log lines as rows of [time, where, level, message]. Feed it a Query: q = Query(\"search_logs\", {query: \"level:error\", minutes: 60}, {rows: []}) then LogTable(q.rows).",
  props: z.object({ rows: z.any(), caption: z.string().optional() }),
  component: KsLogTable,
});
const SearchLink = defineComponent({ name: "SearchLink", description: "A link that opens Discover on a query.", props: z.object({ query: z.string(), label: z.string().optional() }), component: KsSearchLink });
const Stack = defineComponent({
  name: "Stack",
  description: "Vertical layout. The root of every answer.",
  props: z.object({ children: z.array(z.any()) }),
  component: null,
});

export const library = createLibrary({
  root: "Stack",
  components: [Stack, Heading, Text, Callout, Steps, Evidence, Commands, Sources, Proposal, Button, Followups, LogTable, SearchLink],
  componentGroups: [
    { name: "Layout", components: ["Stack"] },
    { name: "Content", components: ["Heading", "Text", "Callout", "Steps"] },
    { name: "Troubleshooting", components: ["Evidence", "Commands", "Sources", "Proposal", "LogTable", "SearchLink"] },
    { name: "Actions", components: ["Button", "Followups"] },
  ],
});
