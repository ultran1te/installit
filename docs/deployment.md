# Deploying `installit.mowalker.ai` on Synteq

This guide walks through deploying the two services that power `installit.mowalker.ai`:

1. **Sandbox Backend (`sandbox/`)** — deployed as a **Synteq Function** (ephemeral microVM running `python3 -m supervisor.server` on port `8080`).
2. **Web Workbench (`web/`)** — deployed as a **Synteq App** (Node 22 Alpine container running SvelteKit `@sveltejs/adapter-node` on port `3000`), bound to `installit.mowalker.ai`.

---

## Prerequisites

- Synteq account with access to **Synteq Functions** and **Synteq Apps** (CLI or Web Console)
- Docker (for optional local image build verification)
- DNS management access for `mowalker.ai`
- Strong random shared secrets generated locally:
  ```bash
  # Generate a 32-byte shared secret for X-Sandbox-Token
  openssl rand -hex 32
  ```

---

## Step 1: Deploy `sandbox/` as a Synteq Function

The sandbox container (`sandbox/Dockerfile`) packages Ubuntu 24.04 with common installer tooling (`curl`, `wget`, `git`, `nodejs`, `npm`, `pnpm`, `python3`, `strace`, `nftables`, `iproute2`), the root-owned supervisor in `/opt/installit-supervisor`, and `sudo`/`systemctl` shims on user `max`'s `$PATH`.

1. **Build & verify locally (optional):**
   ```bash
   docker build -t installit-sandbox:latest ./sandbox
   docker run --rm -p 8080:8080 -e SANDBOX_TOKEN=dev-secret installit-sandbox:latest
   ```

2. **Deploy to Synteq Functions:**
   - Source directory / Dockerfile: `sandbox/Dockerfile`
   - Container port: `8080`
   - Recommended execution timeout: `120s`–`300s` (must exceed the max UI `timeout_sec`)
   - Concurrency: `1` request per microVM instance (ensures strict isolation per inspection)
   - Environment variables on the Synteq Function:

     | Variable | Value | Purpose |
     | --- | --- | --- |
     | `SANDBOX_TOKEN` | `<generated-hex-secret>` | Shared secret required in `X-Sandbox-Token` header on `POST /run` |
     | `SINGLE_RUN_EXIT` | `1` | Instructs the supervisor to self-terminate after finishing a run to discourage warm-VM state reuse |
     | `HOST` | `0.0.0.0` | Bind address inside the microVM |
     | `PORT` | `8080` | Listening HTTP/SSE port |

3. **Record the deployed Function URL** (for example, `https://fn-installit-sandbox.synteq.run`) as `SYNTEQ_FUNCTION_URL`, and obtain your Synteq API key (`SYNTEQ_API_KEY`).

---

## Step 2: Verify Sandbox Capabilities (`GET /health`)

Query the deployed Synteq Function's `/health` endpoint to verify which kernel features are enabled in the Synteq microVM environment:

```bash
curl -fsSL \
  -H "Authorization: Bearer ${SYNTEQ_API_KEY}" \
  "${SYNTEQ_FUNCTION_URL}/health" | jq .
```

Inspect the returned capability flags:
- `overlayfs`: `true` indicates real `mount -t overlay` upperdir capture is active. If `false` (for example if `CAP_SYS_ADMIN` is restricted), `supervisor/overlay.py` automatically falls back to pre/post filesystem snapshot diffing with unified text diffs and SHA-256 hashing.
- `strace`: `true` indicates real-time `execve` / `openat` / `connect` syscall tracing via `ptrace`. If `false`, execution still succeeds with PTY capture, shims, proxy inspection, and FS diffing.
- `nftables` / `cgroup_v2`: informational telemetry on microVM kernel capabilities.

Test an authenticated SSE detonation directly against the Function:

```bash
curl -N -X POST "${SYNTEQ_FUNCTION_URL}/run" \
  -H "Authorization: Bearer ${SYNTEQ_API_KEY}" \
  -H "X-Sandbox-Token: ${SANDBOX_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"mode":"command","command":"echo hello-from-synteq && uname -a","timeout_sec":30,"egress_rps":5}'
```

Confirm events stream incrementally (`event: run.started`, `event: terminal.chunk`, `event: fs.diff`, `event: analysis.complete`, `event: run.finished`).

---

## Step 3: Deploy `web/` as a Synteq App

The web container (`web/Dockerfile`) uses a multi-stage Node 22 Alpine build producing a slim non-root runtime serving SvelteKit (`node build`) on port `3000`.

1. **Build & verify locally (optional):**
   ```bash
   docker build -t installit-web:latest .
   docker run --rm -p 3000:3000 \
     -e BASIC_AUTH_USER=max \
     -e BASIC_AUTH_PASS=maxmaxmax \
     installit-web:latest
   ```

2. **Create a Synteq App:**
   - Source directory / Dockerfile: `web/Dockerfile`
   - Container port: `3000`
   - Health check path: `GET /api/health` (intentionally unauthenticated so Synteq readiness & liveness checks succeed with HTTP `200`)
   - Response streaming: ensure response buffering is disabled so `text/event-stream` chunks flush immediately (`/api/runs` already emits `Cache-Control: no-cache, no-transform` and `X-Accel-Buffering: no`)

---

## Step 4: Configure Web App Environment Variables

Set the following environment variables in the Synteq App settings:

| Variable | Example / Default | Required | Notes |
| --- | --- | --- | --- |
| `BASIC_AUTH_USER` | `max` | Recommended | HTTP Basic Auth username (defaults to `max` if unset) |
| `BASIC_AUTH_PASS` | `maxmaxmax` *(rotate for prod)* | Recommended | HTTP Basic Auth password verified with SHA-256 + `crypto.timingSafeEqual` |
| `SYNTEQ_FUNCTION_URL` | `https://fn-installit-sandbox.synteq.run` | Yes (for live VM) | Base URL of the deployed Python sandbox Function (no trailing slash) |
| `SYNTEQ_API_KEY` | `sq_live_...` | Yes (for Synteq) | Sent as `Authorization: Bearer <key>` to `SYNTEQ_FUNCTION_URL` |
| `SANDBOX_TOKEN` | `<same-secret-as-sandbox>` | Yes | Sent as `X-Sandbox-Token` to the sandbox supervisor |
| `LOCAL_SANDBOX_URL` | *(leave empty in prod)* | No | Local dev only (`http://127.0.0.1:8080`) |
| `ORIGIN` | `https://installit.mowalker.ai` | Yes | Required by `@sveltejs/adapter-node` for CSRF origin validation behind TLS reverse proxies |
| `PORT` | `3000` | Default `3000` | Node HTTP listen port |
| `HOST` | `0.0.0.0` | Default `0.0.0.0` | Node bind address |

> Note: If `SYNTEQ_FUNCTION_URL` is temporarily left empty during initial rollout, the web app stays fully functional in `simulator` mode until you plug in the Function URL and API key.

---

## Step 5: Bind Custom Domain (`installit.mowalker.ai`) & DNS

1. In the Synteq App dashboard, attach the custom domain `installit.mowalker.ai`.
2. Synteq will provide either a target hostname (`CNAME`) or static ingress IPv4/IPv6 addresses (`A` / `AAAA`).
3. At your DNS provider for `mowalker.ai`, create the corresponding record:
   - **CNAME (preferred for subdomain):**
     - **Type:** `CNAME`
     - **Name / Host:** `installit`
     - **Target:** `<your-app-target>.synteq.app` (exact value from Synteq dashboard)
     - **TTL:** `300` (5 minutes)
   - **Or A record** if Synteq provides a dedicated IPv4 address:
     - **Type:** `A`
     - **Name / Host:** `installit`
     - **Value:** `<synteq-ingress-ip>`
4. Wait for DNS propagation and verify Synteq has issued and activated the TLS certificate for `https://installit.mowalker.ai`:
   ```bash
   dig +short CNAME installit.mowalker.ai
   dig +short A installit.mowalker.ai
   ```

---

## Step 6: End-to-End Production Verification

Run these four checks once DNS and TLS are live:

1. **Readiness probe (unauthenticated `200 OK`):**
   ```bash
   curl -fsSL https://installit.mowalker.ai/api/health | jq .
   ```
   Expect:
   ```json
   {
     "status": "ok",
     "service": "installit.mowalker.ai",
     "backend_mode": "synteq",
     "synteq_configured": true
   }
   ```

2. **Basic Auth & security headers enforcement (unauthenticated `401`):**
   ```bash
   curl -i https://installit.mowalker.ai/
   ```
   Verify:
   - Status is `401 Unauthorized`
   - `WWW-Authenticate: Basic realm="installit.mowalker.ai", charset="UTF-8"`
   - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`

3. **Authenticated live SSE run through `/api/runs`:**
   ```bash
   curl -N -u "max:${BASIC_AUTH_PASS}" \
     -H "Content-Type: application/json" \
     -H "Origin: https://installit.mowalker.ai" \
     -X POST https://installit.mowalker.ai/api/runs \
     -d '{"mode":"command","command":"curl -LO \"https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl\" && chmod +x kubectl"}'
   ```
   Verify `X-Installit-Backend: synteq` in response headers and live SSE events ending in `analysis.complete` (`CLEAN`) and `run.finished`.

4. **Browser smoke test:**
   - Open `https://installit.mowalker.ai` in your browser and authenticate.
   - Run one clean example (`kubectl`) and one malicious example (`fastdev-cli`).
   - Refresh the page and verify both runs reload from browser-local IndexedDB (`installit_mowalker_db`).

---

## Security & Operations Checklist

- [ ] Replace default `BASIC_AUTH_PASS=maxmaxmax` before sharing or exposing long-term.
- [ ] Ensure `SANDBOX_TOKEN` matches between the Synteq App (`web/`) and Synteq Function (`sandbox/`).
- [ ] Keep `SINGLE_RUN_EXIT=1` enabled on the Synteq Function so microVMs do not carry over state across runs.
- [ ] Keep `ORIGIN=https://installit.mowalker.ai` set on the Synteq App so SvelteKit CSRF protection accepts browser `POST /api/runs` requests.
- [ ] Confirm `/api/health` returns `backend_mode: "synteq"` and `synteq_configured: true`.
