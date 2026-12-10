# installit

**Detonate untrusted install scripts before running them on your machine.**

`installit` is a live security detonation workbench for `curl | bash` installers, `npm install -g` packages, `pip install git+...` repos, and standalone shell scripts. It executes commands inside isolated, ephemeral Linux microVMs and streams real-time kernel, filesystem, network, and credential-canary telemetry to a web forensics console over Server-Sent Events (SSE).

---

## Why It Matters

Modern developer install commands and package lifecycle hooks (`postinstall`, `setup.py`) routinely run arbitrary code with full access to developer secrets (`~/.aws`, `~/.ssh`, `.env`, `.npmrc`, browser login databases) and shell persistence (`~/.bashrc`, `systemd`). `installit` turns "hope this install script is safe" into a fast, visual inspection workflow.

---

## Key Engineering Highlights

- **Isolated MicroVM Sandbox (`sandbox/`)**: Whole-system `root_overlayfs` diffing across `/` (capturing created, modified, deleted, and self-deleting ephemeral files with unified diffs), `strace` + Go CO-RE **eBPF** tracing (`sandbox/ebpf/`), kernel-exploit & privilege-escalation syscall detection, safe `sudo`/`su`/`pkexec`/`doas`/`systemctl` shims, and `nftables` proxy egress enforcement.
- **Honeypot Canaries & TLS Inspection**: Plants unique per-run fake credentials (`~/.aws/credentials`, `~/.ssh/id_rsa`, `.env`, `.npmrc`, Chrome/Firefox stores) and inspects outbound HTTP/HTTPS traffic through an ephemeral TLS MITM + SSRF-blocking egress proxy for plain, base64, URL, and hex exfiltration.
- **Live Forensics Console (`web/`)**: SvelteKit 2 + Svelte 5 + TypeScript observability UI streaming live SSE telemetry into an interactive execution timeline, hierarchical process tree, two-pane unified filesystem diff explorer, egress monitor, ANSI PTY terminal, risk verdict, and browser-local IndexedDB run history.

---

## Architecture

```mermaid
flowchart LR
    UI["Web Console (web/)\nSvelteKit 5 · SSE · IndexedDB"]
    API["SvelteKit Server\nBasic Auth · /api/runs Proxy · Simulator"]
    Sup["Sandbox Supervisor (sandbox/)\nPython 3.12 · Ephemeral MicroVM"]
    Trace["Detonation & Tracing\nroot_overlayfs · eBPF / strace · Shims"]
    Proxy["Egress MITM Proxy\nTLS Inspect · SSRF Guard · Canary Scanner"]

    UI -- "POST /api/runs (SSE)" --> API
    API -- "Stream SSE" --> Sup
    Sup --> Trace
    Trace -- "nftables enforced" --> Proxy
    Proxy -- "Network + Leak Events" --> Sup
    Sup -- "Live Telemetry Events" --> API
    API -- "Unbuffered SSE" --> UI
```

---

## Quick Start

### Web Console (`web/`)

Runs out of the box with a built-in SSE simulator, or connects automatically to a local or remote sandbox supervisor:

```bash
cd web
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:3000` (default local Basic Auth credentials are configured in `web/.env`).

### Local Sandbox Supervisor (`sandbox/`)

```bash
cd sandbox
python3 -m supervisor.server
```

Run tests:

```bash
python3 -m unittest discover -s sandbox/tests -v
cd sandbox/ebpf && go test ./...
```

### Container Builds

```bash
docker build -t installit-sandbox:latest ./sandbox
docker build -t installit-web:latest ./web
```

---

## Repository Structure

| Directory | Contents |
| --- | --- |
| `web/` | SvelteKit 2 + Svelte 5 + TypeScript console, SSE client & simulator, IndexedDB history, Basic Auth, `Dockerfile`. |
| `sandbox/` | Python 3.12+ microVM supervisor (`overlay.py`, `tracer.py`, `proxy.py`, `honeypot.py`, `shims.py`, `analyzer.py`), Ubuntu 24.04 multi-stage `Dockerfile`, unit tests. |
| `sandbox/ebpf/` | Go + CO-RE eBPF tracing & TLS uprobe agent (`installit-ebpf`). |
