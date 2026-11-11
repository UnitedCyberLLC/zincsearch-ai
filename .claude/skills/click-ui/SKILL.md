---
name: click-ui
description: >-
  Build interfaces using the Click UI design system (@clickhouse/click-ui).
  Use this skill when working with ClickHouse frontend projects, React components using Click UI,
  or when the user mentions Click UI components like Button, TextField, Dialog, Table, etc.
globs: ['**/*.tsx', '**/*.jsx', '**/*.ts']
version: 0.1.0
alwaysApply: false
---

## Overview
Click UI is the official design system and component library for ClickHouse, built with React, TypeScript, and styled-components. This skill provides guidance for effectively using Click UI in development workflows.

**Official Documentation**: https://clickhouse.design/click-ui  
**GitHub Repository**: https://github.com/ClickHouse/click-ui  
**NPM Package**: `@clickhouse/click-ui`

---

## Critical First Steps

**ESSENTIAL AI-SPECIFIC RESOURCE**: https://clickhouse.design/click-ui/ai-quick-reference
This page is specifically designed for AI assistants and contains:
- Complete component props reference
- All 165 icon names and 58 logo names
- Common error patterns to avoid
- State management patterns
- Validation examples
- Type definitions

**ALWAYS consult the official documentation** at https://clickhouse.design/click-ui when:
- Learning about a specific component's API
- Understanding current best practices
- Checking for updates or changes
- Reviewing component examples
- Exploring design patterns

---

## Essential Setup & Provider Pattern

Every Click UI application MUST be wrapped in `ClickUIProvider`:

```typescript
import { ClickUIProvider } from '@clickhouse/click-ui'

function App() {
  return (
    <ClickUIProvider theme="dark">
      {/* App components */}
    </ClickUIProvider>
  )
}
```

*Note: Click UI uses styled-components for styling. No CSS imports are required as styles are injected automatically.*

---

## Component Catalog by Category

| Category | Components |
| :--- | :--- |
| **Layout** | Container, Grid, GridContainer, Panel |
| **Forms** | TextField, TextArea, NumberField, PasswordField, SearchField, Checkbox, RadioGroup, Switch, Select, AutoComplete, DatePicker, DateRangePicker, FileUpload, Label |
| **Display** | Text, Title, Badge, Avatar, BigStat, CodeBlock, ProgressBar, Icon, Logo, Link |
| **Navigation** | Tabs, FileTabs, FullWidthTabs, Accordion, MultiAccordion, VerticalStepper, Pagination |
| **Sidebar** | SidebarNavigationItem, SidebarNavigationTitle, SidebarCollapsibleItem, SidebarCollapsibleTitle |
| **Overlays** | Dialog, Flyout, Popover, Tooltip, HoverCard, ConfirmationDialog |
| **Actions** | Button, ButtonGroup, IconButton, Dropdown, ContextMenu |
| **Feedback** | Alert, Toast, ToastProvider |
| **Data** | Table, Cards, DateDetails |
| **Utilities** | Spacer, Separator |

---

## Core Usage Patterns

### 1. Theme Switching
```typescript
import { ClickUIProvider, Switch, ThemeName } from '@clickhouse/click-ui'
import { useState } from 'react'

function App() {
  const [theme, setTheme] = useState<ThemeName>('dark')

  return (
    <ClickUIProvider theme={theme}>
      <Switch
        checked={theme === 'dark'}
        onCheckedChange={(checked) => setTheme(checked ? 'dark' : 'light')}
        label="Dark mode"
      />
    </ClickUIProvider>
  )
}
```

### 2. Form Components
```typescript
import { TextField, NumberField, Select, Button, Container } from '@clickhouse/click-ui'
import { useState } from 'react'

function Form() {
  const [username, setUsername] = useState('')
  const [country, setCountry] = useState('')

  return (
    <Container orientation="vertical" gap="md">
      <TextField
        label="Username"
        placeholder="Enter username"
        value={username}
        onChange={setUsername}
      />
      <Select
        label="Country"
        options={countries}
        value={country}
        onSelect={setCountry}
      />
      <Button label="Submit" type="primary" onClick={handleSubmit} />
    </Container>
  )
}
```

### 3. Dialog / Modal
```typescript
import { Dialog, Button } from '@clickhouse/click-ui'
import { useState } from 'react'

function ModalExample() {
  const [open, setOpen] = useState(false)

  return (
    <>
      <Button label="Open Dialog" onClick={() => setOpen(true)} />
      <Dialog open={open} onOpenChange={setOpen}>
        <Dialog.Content title="My Dialog" onClose={() => setOpen(false)}>
          <p>Dialog content goes here</p>
        </Dialog.Content>
      </Dialog>
    </>
  )
}
```
