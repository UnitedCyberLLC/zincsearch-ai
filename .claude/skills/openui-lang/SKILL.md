---
name: openui-lang
description: >-
  Guide and reference for OpenUI architecture, openui-lang declarative UI generation,
  OpenUI SDK package selection (@openuidev/*), and AI-assisted development integration
  (Context7 MCP, Agent Skills, llms.txt).
  Use when building generative dashboards, CRUD interfaces, and monitoring tools that separate
  one-time LLM UI generation from zero-latency runtime tool execution (via Function Map or MCP).
---

# OpenUI Architecture, SDK & openui-lang Reference

OpenUI separates **generation** from **execution**. The LLM generates the interface once using a compact declarative format (`openui-lang`). After generation, the UI runs independently: handling state, fetching data, executing mutations, and responding to user actions with zero LLM involvement.

---

## 1. Key Principles & Architecture

1. **One-Time Generation**: The LLM receives the component library specification and available tools (MCP or Function Map) and outputs declarative `openui-lang` code describing layout, data sources, and bindings.
2. **Independent Execution**: The OpenUI Renderer parses the generated code. Queries (`Query("tool_name")`) and mutations (`Mutation("tool_name")`) run directly against your application tools—no LLM roundtrips or token costs on user clicks.
3. **Reactive State**: Variables (`$var`) trigger automatic re-fetches for dependent queries whenever values change from user controls or actions.
4. **Incremental Editing**: When refining UI in subsequent turns, the LLM outputs patch-only statements (e.g. 3 lines instead of 20 lines), which the parser merges into the active AST while preserving state.

---

## 2. OpenUI SDK Package Map & Selection Guide

Source: [https://www.openui.com/docs/api-reference](https://www.openui.com/docs/api-reference)

| Package | Scope & Use Case |
| :--- | :--- |
| **`@openuidev/lang-core`** | Framework-agnostic parser, prompt-generation, runtime evaluation, `Query`/`Mutation` AST, and JSON schemas. Use for Node/Edge backends without UI framework dependencies. |
| **`@openuidev/react-lang`** | React runtime primitives: `defineComponent`, `createLibrary`, `<Renderer />`, context hooks, action types, and form validation. |
| **`@openuidev/react-headless`** | Bring-your-own UI chat state: `ChatProvider`, `useThread`/`useThreadList`, streaming protocol adapters (OpenAI, AG-UI), and message converters. |
| **`@openuidev/react-ui`** | High-level `AgentInterface` ready-made artifact chat surface with thread history and prebuilt component libraries (`openuiLibrary`, `openuiChatLibrary`). |
| **`@openuidev/assistant-ui`** | OpenUI tool renderers, model instructions, and toolkit wiring for applications built with `assistant-ui`. |
| **`@openuidev/langchain`** | LangChain & LangGraph agent stream transformers converting protocol-v2 events into AG-UI SSE streams for OpenUI frontends. |
| **`@openuidev/react-email`** | Pre-built email component templates and prompt options rendered to HTML via React Email. |
| **`@openuidev/vue-lang`** | Vue 3 bindings: `defineComponent`, `createLibrary`, `<Renderer />`, and composables. |
| **`@openuidev/svelte-lang`** | Svelte 5 bindings: `defineComponent`, `createLibrary`, `<Renderer />`, and context helpers. |
| **`@openuidev/browser-bundle`** | Script-tag, CDN, and iframe embeds (`window.__OpenUI`) packaging renderer, React, and styles without a build step. |
| **`@openuidev/devtools`** | Development-only floating debug panel displaying captured events, error traces, and stream timing. |
| **`@openuidev/cli`** | CLI tool for scaffolding (`openui create`), key generation (`openui generate-api-key`), and prompt/schema generation (`openui generate`). |

---

## 3. openui-lang Code Example

```text
$title = ""
$priority = "medium"
createResult = Mutation("create_ticket", {title: $title, priority: $priority})
tickets = Query("list_tickets", {}, {rows: []})
submitBtn = Button("Create", Action([@Run(createResult), @Run(tickets), @Reset($title, $priority)]))

form = Form("create", submitBtn, [
  FormControl("Title", Input("title", $title)),
  FormControl("Priority", Select("priority", $priority, [
    SelectItem("low", "Low"), SelectItem("medium", "Medium"), SelectItem("high", "High")
  ]))
])

tbl = Table([Col("Title", tickets.rows.title), Col("Priority", tickets.rows.priority)])
root = Stack([CardHeader("Ticket Tracker"), form, tbl])
```

---

## 4. Tool Provider Integration

The OpenUI `<Renderer />` accepts a `toolProvider` prop connecting tools to the UI runtime.

### Option A: Function Map (Client or Server Functions)
```tsx
import { Renderer } from "@openuidev/react-lang";

<Renderer
  library={library}
  response={code}
  toolProvider={{
    list_tickets: async () => fetch("/api/tickets").then((r) => r.json()),
    create_ticket: async (args) =>
      fetch("/api/tickets", { method: "POST", body: JSON.stringify(args) }).then((r) => r.json()),
  }}
/>
```

### Option B: Model Context Protocol (MCP) Client
```tsx
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const client = new Client({ name: "my-app", version: "1.0.0" });
await client.connect(new StreamableHTTPClientTransport(new URL("/api/mcp")));

<Renderer library={library} response={code} toolProvider={client} />
```

---

## 5. AI-Assisted Development Integration

### Context7 MCP Server Integration
```text
use library /thesysdev/openui
```
Quick setup: `npx ctx7 setup`

### Agent Skill Installation
```bash
npx skills add thesysdev/skills --skill openui
```

### LLM-Friendly Docs
* [`/llms.txt`](https://www.openui.com/llms.txt) — Documentation index.
* [`/llms-full.txt`](https://www.openui.com/llms-full.txt) — Full documentation compiled into a single file.

---

## 6. Full End-to-End Workflow

1. **Define Tool Schemas (`tools.ts`)**: Export array of `ToolSpec` objects defining input/output JSON schemas.
2. **Generate Prompt & Call LLM (`route.ts`)**:
   ```ts
   import { generateSystemPrompt, type LibrarySpec } from "@openuidev/lang-core";

   const systemPrompt = generateSystemPrompt({
     library: componentSpec as LibrarySpec,
     promptOptions: { tools, toolCalls: true, bindings: true },
   });

   const completion = await openai.chat.completions.create({
     model: "gpt-4o-mini",
     stream: true,
     messages: [
       { role: "system", content: systemPrompt },
       { role: "user", content: "Build a ticket tracker with a create form and table" }
     ],
   });
   ```
3. **Render UI Output (`page.tsx`)**: Stream text into `<Renderer />` with active `toolProvider`.
