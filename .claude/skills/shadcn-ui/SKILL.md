---
name: shadcn-ui
description: >-
  Comprehensive guide and reference for shadcn/ui components, CLI usage, theming,
  installation (Vite, Next.js, Remix, Astro), forms, dark mode, React 19, Tailwind CSS v4,
  and MCP server integration.
---

# shadcn/ui Developer & AI Assistant Guide

`shadcn/ui` is a collection of re-usable, accessible, and customizable components built with TypeScript, Tailwind CSS, and Radix UI primitives. It is open source, open code, and AI-ready, providing a CLI tool and registry system to install and manage UI code directly in your repository.

---

## 1. Quick Start & CLI Usage

### Initializing in a Project
```bash
# Initialize shadcn/ui configuration (creates components.json & installs base utility `cn`)
npx shadcn@latest init
```

### Adding Components
```bash
# Add specific components
npx shadcn@latest add button dialog input table card sidebar

# Add all available components
npx shadcn@latest add --all
```

### Configuration (`components.json`)
The `components.json` file controls component installation paths, Tailwind CSS version, CSS variables, and aliases:
```json
{
  "$schema": "https://ui.shadcn.com/schema.json",
  "style": "new-york",
  "rsc": false,
  "tsx": true,
  "tailwind": {
    "config": "tailwind.config.js",
    "css": "src/index.css",
    "baseColor": "zinc",
    "cssVariables": true,
    "prefix": ""
  },
  "aliases": {
    "components": "@/components",
    "utils": "@/lib/utils",
    "ui": "@/components/ui"
  }
}
```

---

## 2. Component Catalog Index

### Form & Input
* **Button** (`npx shadcn@latest add button`): Button component with primary, secondary, destructive, outline, ghost, and link variants.
* **Button Group**: Group multiple related buttons together.
* **Input** & **Input Group**: Text input with support for prefix/suffix addons.
* **Input OTP**: One-time password input component.
* **Field**: Form field container with auto-associated label and error validation message.
* **Textarea**: Multi-line text entry component.
* **Checkbox**, **Radio Group**, **Switch**, **Slider**: Selection inputs.
* **Select** & **Native Select**: Dropdown select and styled native select.
* **Calendar** & **Date Picker**: Date selection combining calendar popovers.
* **Combobox**: Searchable autocomplete select component (built with Command).
* **Label**: Accessible form label primitive.

### Layout & Navigation
* **Sidebar**: Collapsible, responsive sidebar layout system for dashboard applications.
* **Accordion**: Collapsible content panels.
* **Breadcrumb**: Path-based navigation hierarchy.
* **Navigation Menu**: Accessible top-level navigation with hover dropdowns.
* **Tabs**: Accessible tabbed interface panels.
* **Scroll Area**: Custom scrollbar container.
* **Resizable**: Resizable panel splitters.
* **Separator**: Visual content divider.

### Overlays & Dialogs
* **Dialog**: Modal dialog popup.
* **Alert Dialog**: Confirmation modal for critical actions.
* **Sheet**: Slide-out panel (side drawer).
* **Drawer**: Mobile-friendly bottom drawer (powered by Vaul).
* **Popover**, **Tooltip**, **Hover Card**: Contextual floating popups.
* **Dropdown Menu**, **Context Menu**, **Menubar**: Action and navigation menus.
* **Command**: Fast command palette (`cmdk`).

### Feedback & Status
* **Alert**: Inline notification callout banner.
* **Toast** / **Sonner**: Opinionated toast notifications (powered by Sonner).
* **Progress** & **Spinner**: Progress bar and loading indicator.
* **Skeleton**: Shimmer loading placeholder.
* **Badge**: Status pill badge.
* **Empty**: Styled empty-state container for zero-data views.

### Display & Media
* **Card**: Flexible content container with Header, Title, Content, and Footer primitives.
* **Table** & **Data Table**: TanStack Table integration for sorting, pagination, filtering, and column visibility.
* **Chart**: High-performance charts powered by Recharts.
* **Carousel**: Touch-friendly carousel powered by Embla Carousel.
* **Avatar**: User profile image fallback container.
* **Aspect Ratio**: Enforces fixed width/height proportions.
* **Typography**: Styled headings, prose paragraphs, and blockquotes.
* **Kbd**: Keyboard shortcut key indicator (`Ctrl + K`).

---

## 3. Framework Installation Guides

* **Next.js**: [https://ui.shadcn.com/docs/installation/next](https://ui.shadcn.com/docs/installation/next)
* **Vite (React)**: [https://ui.shadcn.com/docs/installation/vite](https://ui.shadcn.com/docs/installation/vite)
* **Remix**: [https://ui.shadcn.com/docs/installation/remix](https://ui.shadcn.com/docs/installation/remix)
* **Astro**: [https://ui.shadcn.com/docs/installation/astro](https://ui.shadcn.com/docs/installation/astro)
* **TanStack Start**: [https://ui.shadcn.com/docs/installation/tanstack](https://ui.shadcn.com/docs/installation/tanstack)

---

## 4. Modern Stack Features

### React 19 & Tailwind CSS v4
* Supports React 19 Server Actions, `useActionState`, and `useFormStatus`.
* Tailwind CSS v4 support using CSS variables (`@theme` blocks) and zero-config setup.

### Dark Mode & Theming
* Theme switching using `next-themes` or custom React context providers.
* Configurable color palettes: Slate, Gray, Zinc, Neutral, Stone.

### Forms & Validation
* Integration with **React Hook Form** + **Zod** schema validation.
* Support for **TanStack Form** and server-driven form actions.

---

## 5. MCP Server & Registry Integration

### Model Context Protocol (MCP) Server
`shadcn/ui` includes an official MCP server allowing AI coding assistants to search, inspect, and install components dynamically:

```bash
# Run shadcn MCP server locally
npx @shadcn/ui-mcp
```

### Custom Registries
Publish and distribute reusable UI components across projects using `registry.json` and `registry-item.json` specifications:
* [Registry Docs](https://ui.shadcn.com/docs/registry)
* [Registry Schema](https://ui.shadcn.com/schema/registry.json)
* [Registry Item Schema](https://ui.shadcn.com/schema/registry-item.json)
