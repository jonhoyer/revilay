# `revilay`

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Ffireschnupfen%2Frevilay%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)
[![Run on Google Cloud](https://deploy.cloud.run/button.svg)](https://deploy.cloud.run/?git_repo=https://github.com/fireschnupfen/revilay&dir=deploy/gcp)

**`revilay`** is a stateless, cloud-agnostic HTTP API, **Autodesk Construction Cloud (ACC) / APS Webhooks** orchestrator, and remote **Model Context Protocol (MCP)** client for **Autodesk Revit 2026** Design Automation — powered by [`revire`](https://github.com/fireschnupfen/revire) (`revit-da-runner` + `revit-wire`).

A single hardened non-root container image (`ghcr.io/fireschnupfen/revilay:latest`) deploys unmodified with **scale-to-zero** on **Google Cloud Run**, **Azure Container Apps**, and **AWS Lambda** — secured end-to-end with **100% Autodesk-native authentication and ACC Project Administrator RBAC** (zero Azure/Entra or cloud-SDK lock-in).

---

## Architecture & Security Model

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Project Admin / AI Agent (MCP)           Autodesk APS / ACC Cloud   │
│  Door 1: Autodesk 3LO Bearer JWT          Door 2: x-adsk-signature   │
│  (ACC Project Admin RBAC — Zero API Keys) (Fail-closed HMAC + Replay)│
└──────────────────┬───────────────────────────────────┬───────────────┘
                   │ /api/auth/*, /api/run             │ POST /api/webhook
                   │ /api/webhooks, /api/status        │ (sync, publish, version)
                   ▼                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│  revilay (FastAPI + Uvicorn in a single non-root Docker image)       │
│  • Stateless Autodesk OAuth Relay (/api/auth/login, callback, refresh│
│  • Single-Rule ACC RBAC: Active Project Admin on target project      │
│  • GitHub Script Modes: Live auto_latest vs. locked 40-char SHA      │
│  • Webhook Replay Guard (timestamp window + sha256(raw_body) dedup)  │
│  • SSRF HTTPS/IP Guard, 1 MB Body Cap, Error Sanitization & Audit Log│
│  • Infinite sync-loop guard (OSS state bucket) & WorkItem polling    │
└──────────────────────────────────┬───────────────────────────────────┘
                                   │ Python library calls
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│  revire: revit-da-runner + revit-wire                                │
│  • Script/package/GitHub resolution & wheelhouse builder             │
│  • Content-addressed SHA-256 OSS caching                             │
│  • ACC storage URN / Cloud Model resolution                          │
│  • OmniScript AppBundle, Activity & WorkItem execution               │
└──────────────────────────────────────────────────────────────────────┘
```

### Key Security Highlights
- **100% Autodesk-Native SSO & Single-Rule RBAC:** Callers sign in with their Autodesk Account (`revilay login`) using read-only scopes (`openid user-profile:read data:read`). Both `/api/webhooks` and `/api/run` verify via the ACC Admin API (`GET /construction/admin/v1/projects/{projectId}/users`) that the caller is an **active Project Administrator (`accessLevels.projectAdmin == true`)** on that specific ACC project. *(Hub Admins join a project in ACC first, which automatically grants Project Admin rights per Autodesk's native audit model.)*
- **Confused-Deputy & Email Verification:** Bearer JWTs are pinned to your `APS_CLIENT_ID` and verified against `https://api.aps.autodesk.com/userinfo` (`email_verified == true`).
- **Fail-Closed Webhooks & Anti-Replay:** `REQUIRE_WEBHOOK_SIGNATURE=true` by default; `POST /api/webhook` enforces both a 10-minute event timestamp window and 24-hour `sha256(raw_body)` replay deduplication.
- **SSRF & Payload Hardening:** Strict `1 MB` max request body (`413`) and DNS-resolving HTTPS-only outbound URL validation blocking cloud metadata (`169.254.169.254`), loopback, and private IP ranges.
- **Per-Webhook GitHub Update Strategy (`pin_commit`):** Choose per webhook between **live central updates** (`pin_commit=False`, automatically pulling tested fixes pushed to a central repo) or **immutable commit pinning** (`pin_commit=True` / `--pin-commit`, locking the exact 40-char Git SHA).

---

## Quickstart (Admin vs. Project Admins)

### 1. Prerequisites (Once per Organization)
1. Create an [Autodesk Platform Services (APS)](https://aps.autodesk.com/myapps) Traditional Web Application (`APS_CLIENT_ID` + `APS_CLIENT_SECRET`) with **Design Automation**, **Data Management**, **ACC Admin**, **OSS**, and **Webhooks** APIs enabled.
2. Add Callback URLs to that APS app:
   - `https://<your-revilay-domain>/api/auth/callback` *(for `revilay login` SSO)*
   - `http://localhost:8080/` *(optional — only needed once on an admin machine if running `revilay sync-token` to enable `sync_with_central=True`)*
3. Authorize the Client ID in **ACC Account Admin → Settings → Custom Integrations**.

### 2. Admin Setup Wizard (`revilay init`)
Generate a `.env` file (with a compliant alphanumeric `APS_WEBHOOK_SECRET`), verify 2-legged OAuth, and register your HMAC secret across `US` and `EMEA`:

```bash
uvx revilay init

# Optional (once, if using `--sync` / `sync_with_central=True` model write-back):
# Sign in with your dedicated bot/service Autodesk account to seed its 3LO refresh token in OSS
uvx revilay sync-token
```

### 3. Project Admins & AI Agents (Zero Secrets on Laptops)
Project Admins only need `REVILAY_BASE_URL` — `APS_CLIENT_SECRET` never leaves the server:

```bash
# Sign in with your Autodesk Account & verify status
REVILAY_BASE_URL=https://revilay.<company>.com uvx revilay login
REVILAY_BASE_URL=https://revilay.<company>.com uvx revilay whoami

# Run a Python script on an ACC Revit Cloud Model (requires Project Admin on that project)
REVILAY_BASE_URL=https://revilay.<company>.com uvx revilay run \
  -s my_script.py \
  -m "https://acc.autodesk.eu/docs/files/projects/..." \
  --sync

# Launch the MCP server for Claude Desktop, Cursor, or Antigravity
REVILAY_BASE_URL=https://revilay.<company>.com uvx --from revilay revilay-mcp
```

---

## Multi-Cloud Deployment & Production Hardening

### Google Cloud Run
```bash
gcloud run deploy revilay \
  --image ghcr.io/fireschnupfen/revilay:latest \
  --platform managed \
  --region europe-west1 \
  --allow-unauthenticated \
  --port 8080 \
  --memory 1Gi \
  --max-instances 5 \
  --timeout 900 \
  --env-vars-file .env
```

### Azure Container Apps (Consumption / Scale-to-Zero)
Click **Deploy to Azure** at the top of this README, or deploy [`deploy/azure/main.bicep`](deploy/azure/main.bicep) (`minReplicas: 0`, `maxReplicas: 5`).

### AWS Lambda (Container Image + Function URL)
```bash
cd deploy/aws && sam build && sam deploy --guided
```
Includes `ReservedConcurrentExecutions: 5` and the **AWS Lambda Web Adapter** extension.

### Self-Hosted / On-Prem Company Server (Zero External Cloud Providers)
Run `revilay` on your own Linux or Windows Server VM using [`deploy/self-hosted/`](deploy/self-hosted/README.md), which pairs `ghcr.io/fireschnupfen/revilay:latest` with **Caddy 2** for automatic Let's Encrypt HTTPS, HSTS, internal network isolation, and built-in per-IP rate limiting (`RATE_LIMIT_PER_MINUTE`):
```bash
cd deploy/self-hosted
cp .env.example .env   # Set REVILAY_DOMAIN, ACME_EMAIL, and APS credentials
docker compose up -d
```

### Recommended Edge & Backend Best Practices
1. **Cloudflare WAF Rate-Limiting ("Denial of Wallet" Protection):** In addition to the built-in `5`-instance autoscale caps in `deploy/*`, point a custom domain (`revilay.yourcompany.com`) through Cloudflare with a WAF rate-limiting rule (e.g. `30 requests / minute / IP` on `/api/*`) so L7 request floods are dropped at the edge before invoking your container.
2. **Cloud Secret Managers:** Mount `APS_CLIENT_SECRET` and `APS_WEBHOOK_SECRET` from Google Secret Manager, Azure Key Vault, or AWS Secrets Manager.
3. **Least-Privilege Service Account for `sync_with_central=True`:** Use an **APS Secure Service Account (SSA)** or a dedicated bot Autodesk user (`revilay-bot@company.com`) invited *only* to projects where automated model write-back is desired — never a Hub Admin's personal account.

---

## HTTP API Endpoints

| Method & Path | Auth & RBAC | Description |
| :--- | :--- | :--- |
| `GET /api/health` *(+ `/health`, `/healthz`)* | Public | Liveness/readiness check reporting `"service": "revilay"` and config booleans. |
| `GET /api/auth/login` → `/api/auth/callback` | Public (HMAC `state`) | Stateless Autodesk 3LO browser login (`openid user-profile:read data:read`). |
| `POST /api/auth/refresh` | Public (Read-only guard) | Refreshes caller's read-only Autodesk 3LO token via server credentials. |
| `GET /api/whoami` | Door 1 (Autodesk 3LO) | Verifies caller's Autodesk Bearer token (`client_id` + `email_verified`). |
| `POST /api/run` | Door 1 + **Project Admin** | SSRF-checks URLs, verifies `projectAdmin == true`, and executes `revit_da_runner.execute_pipeline(...)`. |
| `GET /api/status/{workitem_id}` | Door 1 + Owner / **Project Admin** | Polls WorkItem progress; returns `results.json` output and pre-signed S3 `resultDownloadUrl`. |
| `GET /api/webhooks` | Door 1 + **Project Admin** | Lists active webhooks across `US` & `EMEA`, filtered to projects caller administers. |
| `POST /api/webhooks` | Door 1 + **Project Admin** | Registers/updates `sync`, `publish`, `file_version`, or `custom` webhooks (`pin_commit` optional). |
| `DELETE /api/webhooks` *(+ `/{hook_id}`)* | Door 1 + **Project Admin** | Verifies `projectAdmin == true` on the hook's project before deleting. |
| `POST /api/webhook` | Door 2 (HMAC + Anti-Replay) | Verifies raw-body `x-adsk-signature`, replay freshness/dedup, and `sync_guard`; dispatches async DA run (`202`). |
| `POST /api/tasks/refresh-token` | Door 1 + **Project Admin** | Refreshes the server's 3LO `sync_with_central` token in OSS (`?project_id=...`). |
| `POST /api/tasks/bootstrap` | Door 1 + **Project Admin** | Idempotently bootstraps OSS buckets, `OmniScript` AppBundle/Activity, and US/EMEA webhook HMAC token. |

---

## Local Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
revilay serve --reload
```
