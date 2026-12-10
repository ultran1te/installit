# installit.mowalker.ai — Edge Precision (Dark) Design System

Target aesthetic: **Cloudflare Product Engineering (Dark Mode)** — Workers Observability, Zero Trust Gateway, Cloudflare Dash. Calm, authoritative, dense, neutral-dark, architectural. Zero "vibecoded" gradients, neon glows, floating card soup, fake traffic-light dots, or decorative ring gauges.

## 1. Color Tokens (True Neutral Charcoal — Zero Blue/Purple Cast)
```css
:root {
  /* Surfaces (4 disciplined luminance steps) */
  --bg-canvas:   #0B0C0E; /* App shell & page backdrop */
  --bg-surface:  #111315; /* Topbar, sidebar, primary workspace */
  --bg-elevated: #171A1E; /* Inputs, table headers, secondary controls, hover */
  --bg-active:   #1F2329; /* Selected row, active control */
  --bg-terminal: #08090B; /* Inset PTY & code blocks */

  /* 1px Architectural Hairlines */
  --border-subtle:  #1E2126; /* Table rows, internal section dividers */
  --border-default: #2A2E35; /* Inputs, secondary buttons, pane borders */
  --border-strong:  #3A404A; /* Hovered inputs/controls */

  /* Typography */
  --text-primary:   #ECEDEE; /* High-contrast neutral chalk (not harsh #FFF) */
  --text-secondary: #9BA1A6; /* Body copy, metadata, secondary labels */
  --text-muted:     #687076; /* Quiet captions, zero-state values, table headers */

  /* Brand Accent (Cloudflare Signal Orange — used with surgical restraint) */
  --accent:         #F6821F; /* Primary CTA, active 2px tab bar, focus ring, brand mark */
  --accent-hover:   #FF9436;
  --accent-pressed: #DF6D0C;
  --accent-ring:    rgba(246, 130, 31, 0.28);
  --accent-subtle:  rgba(246, 130, 31, 0.10);

  /* Desaturated Semantic Status Colors (accessible on #111315, zero neon) */
  --status-clean:        #34D399;
  --status-clean-bg:     rgba(16, 185, 129, 0.09);
  --status-clean-border: rgba(16, 185, 129, 0.24);

  --status-info:         #60A5FA;
  --status-info-bg:      rgba(96, 165, 250, 0.09);
  --status-info-border:  rgba(96, 165, 250, 0.24);

  --status-warn:         #FBBF24;
  --status-warn-bg:      rgba(245, 158, 11, 0.09);
  --status-warn-border:  rgba(245, 158, 11, 0.25);

  --status-danger:        #F87171;
  --status-danger-bg:     rgba(239, 68, 68, 0.10);
  --status-danger-border: rgba(239, 68, 68, 0.26);
}
```

## 2. Typography & Scale
- UI Sans: `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`
- Telemetry Mono: `'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
- Base size: `13px`, line-height `1.5`, `-webkit-font-smoothing: antialiased`.
- Scale:
  - Run / Section Title: `15px`, weight `600`, letter-spacing `-0.015em`
  - Panel / Sub-header: `13px`, weight `600`
  - Body / Table Cell: `12.5px`–`13px`, weight `400`
  - Table Column Header / Section Kicker: `11px`, weight `500`, uppercase `0.04em`, color `--text-muted`
  - Mono Telemetry / Code / Terminal: `12px`, `line-height: 1.55`, `font-variant-numeric: tabular-nums`
- Always apply `font-variant-numeric: tabular-nums` to scores, counts, PIDs, ports, durations, bytes, and timestamps.

## 3. Structural & Anti-Slop Rules
1. **Full-Bleed Split-Pane Shell (No Floating Card Soup):**
   - `48px` sticky top bar (`border-bottom: 1px solid var(--border-subtle)`).
   - `264px` full-height left history sidebar (`border-right: 1px solid var(--border-subtle)`).
   - Right main workspace composed of clean horizontal bands separated by `1px solid var(--border-subtle)` — no stacked rounded cards floating over gaps.
2. **Tight Geometry & Zero Decorative Shadows:**
   - `--radius-sm: 4px` (buttons, inputs, tags, code blocks), `--radius-md: 6px` (popovers/modals only).
   - Zero `box-shadow` on static elements, zero background gradients, zero glowing neon borders.
3. **Calm Default State (Signal-First Color):**
   - Zero/clean checks render in calm neutral `--text-muted` (e.g., `None`, `0`, `Clean`). Only triggered findings take semantic status color so the eye jumps straight to actual risk.
   - Verdict header uses crisp typography + compact semantic status badge + tabular score (`94 / 100`) — NO decorative SVG ring gauges or oversized colored hero boxes.
   - Terminal pane has NO fake macOS red/yellow/green window dots.
   - No idle pulsing/blinking animations; show live indicator strictly while an SSE run is streaming.
4. **Cloudflare Underline Tabs & 6-Cell Checks Strip:**
   - Checks bar is a single flush 6-column grid (`repeat(6, minmax(0, 1fr))`) separated by `1px` vertical hairlines, clickable to jump to the corresponding forensic tab.
   - Forensic tabs are flush underline tabs with a crisp `2px solid var(--accent)` bottom indicator on the active tab.
5. **Canonical Vocabulary (Calm, Surgical, Engineer-to-Engineer):**
   - Primary CTA: `Run inspection` (running: `Abort`)
   - Verdicts: `Clean`, `Low risk`, `Suspicious`, `Malicious`
   - Tabs: `Overview`, `Terminal`, `Processes`, `Network`, `Filesystem`, `Syscalls`
   - Sidebar: `History` (with `Import`, `Clear`), stored locally in browser IndexedDB
   - Special Checks: `Shell RC`, `Installed binaries`, `Systemd`, `Sudo attempts`, `Canary reads`, `Canary exfil`
