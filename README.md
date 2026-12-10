# installit.mowalker.ai

Personal security detonation and inspection workbench for untrusted install scripts (`curl | bash`, `npm install -g ...`, `pnpm`, standalone `.sh` scripts).

Commands and scripts execute inside ephemeral Ubuntu 24.04 microVMs on **Synteq Functions**, streaming live PTY output, `strace` process/file telemetry, rate-limited egress proxy & canary-exfiltration alerts, shim captures (`sudo`, `systemctl`), and OverlayFS filesystem diffs over Server-Sent Events (SSE) to a Basic-Auth-protected **SvelteKit 2 + Svelte 5** web console with browser-local IndexedDB history.

---

## Architecture

```mermaid
flowchart LR
    Browser["Browser (installit.mowalker.ai)\nSvelteKit 5 UI + IndexedDB History"]
    Web["web/ (Synteq App · Node 22)\nBasic Auth · /api/health · /api/runs SSE Proxy"]
    Sim["Built-in SSE Simulator\n(fallback when no sandbox configured)"]
    Sandbox["sandbox/ (Synteq Function · Ubuntu 24.04)\nPython 3.12+ Supervisor (:8080)"]
    MicroVM["Ephemeral Detonation Workspace\nPTY · strace · sudo/systemctl shims · Honeypot Canaries"]
    Proxy["Rate-Limited Egress Proxy\nToken Bucket · SSRF Guard · Canary Leak Scanner"]
    Diff["OverlayFS / Snapshot Differ\nCreated · Modified (unified diff) · Deleted"]

    Browser -- "HTTP Basic Auth + POST /api/runs (SSE)" --> Web
    Web -. "fallback / force_simulator" .-> Sim
    Web -- "Bearer SYNTEQ_API_KEY + X-Sandbox-Token" --> Sandbox
    Sandbox --> MicroVM
    MicroVM --> Proxy
    Sandbox --> Diff
    Sandbox -- "text/event-stream (docs/protocol.md)" --> Web
    Web -- "unbuffered SSE stream" --> Browser
```

---

## Repository Layout

| Path | Description |
| --- | --- |
| `web/` | Production SvelteKit 2 + Svelte 5 + TypeScript web application (`@sveltejs/adapter-node`), Basic Auth middleware (`src/hooks.server.ts`), `/api/health`, `/api/runs` SSE proxy & built-in simulator, IndexedDB run history, and multi-stage `Dockerfile`. |
| `sandbox/` | Python 3.12+ microVM supervisor (`supervisor/server.py`, `tracer.py`, `proxy.py`, `honeypot.py`, `overlay.py`, `shims.py`, `analyzer.py`), `Dockerfile`, and `unittest` suite. |
| `samples/` | Three standalone interactive visual design system mockups + comparison hub (`index.html`, `sample-a-edge.html`, `sample-b-tactical.html`, `sample-c-hybrid.html`). |
| `docs/protocol.md` | Canonical SSE Telemetry Event Schema (`run.started` through `run.finished` / `run.error`) and the 3 reference demo scenarios. |
| `docs/deployment.md` | Step-by-step guide to deploying `sandbox/` as a Synteq Function, `web/` as a Synteq App on `installit.mowalker.ai`, DNS setup, and capability verification. |

---

## Local Development

### 1. Run the SvelteKit Web App (`web/`)

Works immediately out of the box using the built-in SSE simulator (covering all 3 scenarios from `docs/protocol.md`), or automatically proxies to your local Python supervisor when running:

```bash
cd web
cp .env.example .env
npm install
npm run check
npm run dev
```

Open `http://localhost:3000` and sign in with HTTP Basic Auth (default: `max` / `maxmaxmax`, configured in `web/.env`).

- `/api/health` is unauthenticated so Synteq readiness probes and local checks work directly:
  ```bash
  curl -s http://localhost:3000/api/health
  ```
- When `SYNTEQ_FUNCTION_URL` is unset and `LOCAL_SANDBOX_URL` (`http://127.0.0.1:8080`) is unreachable, `/api/runs` streams the built-in simulator (`backend_mode: "simulator"`).

### 2. Run the Local Python Sandbox Supervisor (`sandbox/`)

In a separate terminal:

```bash
cd sandbox
python3 -m supervisor.server
```

Verify the supervisor health and runtime capabilities:

```bash
curl -s http://127.0.0.1:8080/health
```

Run the sandbox test suite:

```bash
python3 -m unittest discover -s sandbox/tests -v
```

With the local supervisor running on `:8080` and `LOCAL_SANDBOX_URL=http://127.0.0.1:8080` in `web/.env`, the web app automatically switches to `backend_mode: "local"` and streams live detonation telemetry from the local supervisor.

### 3. Review the Visual Design Samples (`samples/`)

Serve the static mockups directory with Python's built-in HTTP server:

```bash
python3 -m http.server 8090 --directory samples
```

Then open `http://localhost:8090/index.html` to compare:
- **Sample A (`sample-a-edge.html`)**: Edge Precision — Cloudflare-inspired daylight architecture
- **Sample B (`sample-b-tactical.html`)**: Falcon Tactical — CrowdStrike-inspired dark telemetry console
- **Sample C (`sample-c-hybrid.html`)**: Perimeter — Hybrid dual-theme workbench

`web/src/app.css` uses clean CSS custom properties (`:root` theme tokens), so once you pick a visual direction, its palette and surface tokens drop straight into the SvelteKit app.

---

## Readiness Checklist

- [x] Shared SSE Telemetry Protocol (`docs/protocol.md`) with all 10 typed events
- [x] Python 3.12+ sandbox supervisor (`sandbox/`) with PTY capture, `strace` parsing, SSRF-protected rate-limited egress proxy, honeypot canaries, `sudo`/`systemctl` shims, OverlayFS + snapshot diff fallback, and behavioral analyzer
- [x] SvelteKit 2 + Svelte 5 web app (`web/`) with timing-safe Basic Auth (`max:maxmaxmax`), security headers, `/api/health`, unbuffered `/api/runs` SSE proxy, built-in 3-scenario SSE simulator, IndexedDB history with JSON export/import, and modular forensic components
- [x] Multi-stage Dockerfiles for both `sandbox/` and `web/`
- [x] Three interactive visual design samples + comparison hub (`samples/index.html`)
- [x] Synteq Function + Synteq App deployment guide (`docs/deployment.md`)
- [ ] Pick preferred visual skin from `samples/index.html`
- [ ] Configure `SYNTEQ_API_KEY`, `SYNTEQ_FUNCTION_URL`, `SANDBOX_TOKEN`, and production `BASIC_AUTH_PASS` and deploy per `docs/deployment.md`
