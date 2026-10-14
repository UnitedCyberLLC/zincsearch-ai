---
name: KubeSearch AI Console
description: A conventional, dense SOC console for Kubernetes triage, in Open Sans, with one action blue and a five-step severity scale.
colors:
  action: "#1f6fd1"
  action-ink: "#ffffff"
  action-dark: "#4c9dff"
  action-ink-dark: "#08182b"
  ground: "#f4f6f9"
  panel: "#ffffff"
  panel-2: "#f8f9fb"
  shell: "#ffffff"
  border: "#dfe3e9"
  border-strong: "#c7cdd6"
  text: "#1b2230"
  text-2: "#4f5b6d"
  text-3: "#6b7686"
  ground-dark: "#14171c"
  panel-dark: "#1b1f26"
  panel-2-dark: "#20252d"
  shell-dark: "#101318"
  border-dark: "#2a2f38"
  border-strong-dark: "#3a414d"
  text-dark: "#e3e8ef"
  text-2-dark: "#a9b3c1"
  text-3-dark: "#8f9aab"
  sev-critical: "#c9302c"
  sev-high: "#b85c00"
  sev-medium: "#8a6d00"
  sev-low: "#1f7a5a"
  sev-info: "#4f5b6d"
  sev-critical-dark: "#ff7b72"
  sev-high-dark: "#f0a35e"
  sev-medium-dark: "#e3c25a"
  sev-low-dark: "#5fcf9c"
  sev-info-dark: "#a9b3c1"
  chart-critical: "#e5534b"
  chart-high: "#f0883e"
  chart-medium: "#e3b341"
  chart-low: "#3fb27f"
  chart-info: "#8b96a8"
typography:
  page-title:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 600
    lineHeight: "28px"
  kpi-value:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "28px"
    fontWeight: 600
    lineHeight: "34px"
  drawer-title:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: "26px"
  title:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 600
  reading:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: "24px"
  body:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
  label:
    fontFamily: "Open Sans Variable, Open Sans, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 600
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Cascadia Mono, JetBrains Mono, Menlo, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
rounded:
  xs: "3px"
  sm: "4px"
  md: "6px"
  lg: "8px"
  full: "50%"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
components:
  panel:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.md}"
    padding: "12px 16px"
  tag:
    backgroundColor: "{colors.panel-2}"
    textColor: "{colors.text-2}"
    rounded: "{rounded.sm}"
    height: "22px"
    padding: "0 8px"
  evidence-key:
    backgroundColor: "transparent"
    textColor: "{colors.action}"
    rounded: "{rounded.xs}"
    height: "18px"
    padding: "0 5px"
  nav-link:
    textColor: "{colors.text-2}"
    rounded: "{rounded.md}"
    height: "36px"
    padding: "0 10px"
  nav-link-active:
    backgroundColor: "rgba(31, 111, 209, 0.1)"
    textColor: "{colors.action}"
  global-search:
    backgroundColor: "{colors.ground}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 8px 0 10px"
  filter-chip:
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 10px"
  button-primary:
    backgroundColor: "{colors.action}"
    textColor: "{colors.action-ink}"
    rounded: "{rounded.md}"
    height: "40px"
---

# Design System: KubeSearch AI Console

## Overview

**Creative North Star: "The Standing Console"**

A modern, conventional SOC console in the class of Security Onion and lite Kibana, built for an operator on an always-on second monitor. It takes the category standard played straight: Open Sans throughout, a system monospace for log and identifier data, flat hairline-bordered panels, and one action blue. Distinction comes from craft (a 4/8 px rhythm, a fixed type scale, strict severity colour discipline) and from AI text that links to its evidence, not from bespoke ornament.

Dark is the working mode (graphite ground, slightly lighter panels); light is a full peer, swapped through the same custom properties. Density is high but calm: 13-14 px working text, tabular numerals in every table, 48 px bars and 36 px rows.

**Key Characteristics:**
- Tonal flat surfaces separated by 1px hairlines; one surface level, no nested cards.
- Action blue is reserved for actions, selection, focus, links and evidence keys.
- Severity is text colour plus a filled dot, never a coloured block behind text.
- Monospace marks machine data (IDs, images, digests, rule subpaths); Open Sans carries everything else.
- Every colour decision ships in a light and a dark value that each pass AA as text.

## Colors

Cool graphite neutrals with a single saturated blue and a five-step severity scale. Tokens are CSS custom properties (`--ks-*`) in `web/src/styles/app.scss`; light values are the `:root` base, dark values apply under `body.body--dark` and `html[data-theme="dark"]`. Frontmatter entries suffixed `-dark` are the dark-theme values of the same role.

### Primary
- **Action Blue** (`action` light, `action-dark` dark): buttons, active nav item, links, focus ring, selected rows, evidence keys, brand mark. Label ink on filled buttons is `action-ink` (white) in light and `action-ink-dark` (deep navy) in dark. A translucent tint of the same blue (10% light, 14% dark) is the hover, selection and active-nav wash and the focus halo.

### Neutral
- **Ground** (`ground`): page background and the inset fill of the search field and diff blocks.
- **Panel** (`panel`) and **Panel 2** (`panel-2`): panel surface, and the one step above/below it for hover, tags, the proposal box.
- **Shell** (`shell`): top bar and left nav; in dark it is the darkest tone, darker than the ground.
- **Hairline** (`border`) and **Strong Hairline** (`border-strong`): panel and row dividers; control outlines, tag and chip borders.
- **Text** (`text`), **Text 2** (`text-2`), **Text 3** (`text-3`): primary, secondary and tertiary (meta, table headers, timestamps).

### Semantic
- **Severity** (`sev-critical`, `sev-high`, `sev-medium`, `sev-low`, `sev-info`): text colour for severity labels, tuned per theme for AA. `chart-*` values are brighter fills for chart bars and sparklines only, identical in both themes. Info reuses secondary text grey.
- Status OK dot uses `chart-low`. Quasar roles in `quasar-variables.sass` (positive #3FB27F, negative #E5534B, warning #E0A43A, info #5C9DFF, secondary #5C6B7F) serve toasts and Quasar components.

### Named Rules
**The Action-Only Blue Rule.** Blue means "you can act on this" or "this is selected". It never encodes severity, category or decoration.
**The Dot-Not-Block Rule.** Severity is expressed by coloured text with an 8px dot. No coloured fills, left stripes or badges behind severity text.
**The Two Values Rule.** Every semantic colour has a light and dark value. A new colour is added to both blocks or not at all.

## Typography

**Display / Body Font:** Open Sans Variable (fallback Open Sans, system-ui, -apple-system, Segoe UI, sans-serif); the face is user-pinned.
**Label/Mono Font:** system monospace stack (ui-monospace, SF Mono, Cascadia Mono, JetBrains Mono, Menlo, Consolas).

**Character:** One humanist sans at a small, steady scale, with weight (400/500/600/700) doing the hierarchy work. Mono appears only for data a human might copy.

### Hierarchy
- **Page title** (600, 20px, 28px line): one h1 per route.
- **KPI value** (600, 28px, 34px): Overview stat panels, with 13px label above and 12px delta below.
- **Drawer title** (600, 18px, 26px): alert detail heading; approval card title is 16px/24px 600.
- **Title** (600, 14px): panel titles, section titles (the latter in text-2).
- **Reading** (400, 15px, 24px): AI briefing and alert summary; briefing capped at 72ch.
- **Body** (400, 14px base; 13px in tables, nav, crumbs, filters): working text.
- **Label** (600, 12px, sentence case): table headers, nav group titles, meta lines, tags. No uppercase and no letter-spacing.
- **Mono** (12.5px `ks-mono`; 12px for sub-lines; 11px inside evidence keys and kbd).

### Named Rules
**The Tabular Rule.** Tables and KPI numbers use tabular numerals.
**The Mono-Means-Data Rule.** Monospace is for identifiers, images, digests, queries and evidence keys, never for headings or emphasis.

## Layout

App shell: a 48px top bar (brand, breadcrumb, global search up to 520px wide, shared time-range toggle, theme toggle, language, user menu) over a 232px left nav in three groups (Security, Analytics, Management) with a collapsible mini mode and a status footer. Pages sit in a container padded 20px 24px 32px, max width 1680px. Spacing runs on 4/8 steps: 4, 6, 8, 12, 16, 24, with 16px as the standard gap between panels and 12px/16px inside panel heads and bodies.

Overview: a 5-up KPI strip in one panel (hairline column dividers), a 7fr/5fr briefing row, and a 3-up bottom row. Alerts and Findings are one panel with filter bar, chips or tabs, then a table. Alert detail opens in a right drawer with 20px 24px padding.

Responsive: at 1280px the KPI strip becomes 3 columns and the bottom row 2; at 1100px breadcrumb and user name hide; at 900px page padding drops to 16px, KPIs go 2-up, grids stack, approval cards stack; at 700px the global search, range toggle and header text buttons hide, replaced by a compact time select (84px) and a search icon; under 480px the wordmark is visually hidden and only the mark remains.

## Elevation & Depth

Flat and tonal. Panels have a hairline border and no shadow; depth between regions comes from the ground/panel/shell tone steps. The only shadows are the small ambient `--ks-shadow` on the Login card (light: 0 1px 2px / 0 1px 3px at 6-8% navy; dark: 0 1px 2px / 0 2px 6px black) and focus halos (3px ring of the action tint on the search field and on a focused approval card).

### Named Rules
**The Hairline Rule.** Separate with 1px borders and tone, not shadows. Only floating or standalone surfaces (Login card) may carry the ambient shadow.
**The Focus Ring Rule.** Keyboard focus is a 2px action-blue outline at 2px offset on everything.

## Shapes

Quietly rounded rectangles. Panels, controls, nav links, chips, inputs and buttons use 6px; tags, kbd, decision stamps and the synthetic-data marker use 4px; evidence keys 3px; the Login card 8px; severity dots, avatars and status dots are circles. Hairline 1px borders everywhere; the decision stamp uses 1.5px.

## Components

### Buttons
- **Shape:** 6px radius, unelevated, no-caps labels.
- **Primary:** filled action blue with theme-appropriate ink (forced via `.q-btn.bg-primary`); Login submit is 40px tall, 600 weight, full width.
- **Hover / Focus:** Quasar defaults plus the global 2px focus outline. Header buttons are text-2, 13px, weight 500.

### Chips and tags
- **Tag** (`ks-tag`): 22px high, 12px text-2 on panel-2 with a strong hairline, 4px radius; for ATT&CK, ATLAS, scanner and namespace labels.
- **Filter chip** (`ks-chip`): 32px, 6px radius, strong hairline, transparent; unselected sits at 55% opacity, selected is full opacity on panel-2, transitions 150ms ease-out. Carries a severity dot and a count.
- **Decision stamp** (`ks-decision`): 12px bold text with 1.5px currentColor border; approved uses sev-low, rejected text colour, expired text-3.

### Panels
- Surface `panel`, 1px border, 6px radius. Head: min-height 48px, padding 12px 16px, bottom hairline, title left (14px/600) and meta (12px text-3) right. Body padding 12px 16px 16px. No nested panels.

### Tables
- Quasar flat tables on transparent ground: 12px/600 text-3 headers in sentence case, hairline rows, tabular numerals, row hover is the action tint, clickable rows get a pointer. Severity, ID and image cells use the severity pattern and mono respectively. Simple tables (Overview) use 8px 16px cell padding with numeric columns right aligned.

### Tabs
- Dense, no-caps, left aligned; 44px min height, 16px horizontal padding, 14px/600 labels, bottom hairline, active colour and indicator in action blue; counts live in the label.

### Detail drawer
- Right drawer on panel colour. Sections spaced 24px with 13px/600 text-2 headings: reading-size AI summary with evidence keys, evidence list (3-column grid rows, top hairline), key/value list, ATT&CK/ATLAS tags, a bordered panel-2 proposal box, and a footer action row above a hairline.

### Inputs / Fields
- Global search: 32px, ground fill, strong hairline, 6px radius, kbd hint; focus swaps the border to action blue and adds a 3px action-tint halo (150ms ease-out). Login uses outlined dense Quasar inputs.

### Navigation
- Left nav: 36px links, 8px side margin, 6px radius, text-2 at weight 500; hover text on panel-2; active is action blue text, action tint wash, weight 600. Group titles 12px/600 text-3. Count badge: 20px pill on border tone. Icons 32px wide slot. Brand: 22px outline mark in action blue with 15px/700 wordmark.

### Evidence key (signature)
- Inline mono chip after AI-generated text: 18px high, 11px mono, 3px radius, action-blue text and 1px action border, transparent; hover fills with the action tint. It opens the source events behind that claim. Every AI claim carries one.

### Sparkline and charts
- Sparkline: 120x32 SVG, 1.5px round-joined line in a severity or chart colour, dashed 2/2 baseline in strong hairline. Severity histograms use `chart-*` fills.

### Synthetic-data marker
- Dashed 1px strong-hairline, 4px radius, 12px text-2 inline label beside any view fed by demo data.

## Do's and Don'ts

### Do:
- **Do** read every colour from a `--ks-*` property so both themes work; add new colours to both blocks.
- **Do** use action blue only for actions, selection, focus, links and evidence keys.
- **Do** express severity as coloured 13px/600 text with an 8px dot.
- **Do** keep one h1 (20px/600) per route, panels with a 48px head, and 16px between panels.
- **Do** put machine data (IDs, images, digests, queries) in mono and numbers in tabular numerals.
- **Do** attach an evidence key to every AI-generated claim and label demo-fed views with the synthetic-data marker.
- **Do** show diff, scope and reversibility on the surface where a decision is taken.

### Don't:
- **Don't** nest cards or put shadows on panels; use hairlines and tone steps.
- **Don't** use coloured side-stripes or filled badges behind severity text.
- **Don't** use blue to mean severity, status or decoration.
- **Don't** introduce another typeface; Open Sans plus system mono only.
- **Don't** hardcode hex values in components (chart text in `SearchResult.vue` is the existing exception).

## Known gaps (true in code)

- Alerts, Findings, Approvals and the AI briefing show synthetic data from `web/src/mock/demo.ts`;
  there is no live API behind them yet. That data stays in English, while the interface text is
  translated (Turkish, Simplified and Traditional Chinese; AI-drafted, awaiting native review).
- The production bundle is about 2 MB and is not code-split.
