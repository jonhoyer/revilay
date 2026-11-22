# `revilay`

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Ffireschnupfen%2Frevilay%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)
[![Run on Google Cloud](https://deploy.cloud.run/button.svg)](https://deploy.cloud.run/?git_repo=https://github.com/fireschnupfen/revilay&dir=deploy/gcp)

**`revilay`** is a stateless, cloud-agnostic HTTP API, **Autodesk Construction Cloud (ACC) / APS Webhooks** orchestrator, and remote **Model Context Protocol (MCP)** client for **Autodesk Revit 2026** Design Automation — powered by [`revire`](https://github.com/fireschnupfen/revire) (`revit-da-runner` + `revit-wire`).

A single container image (`ghcr.io/fireschnupfen/revilay:latest`) deploys unmodified with **scale-to-zero** on **Google Cloud Run**, **Azure Container Apps**, and **AWS Lambda** — with zero cloud-vendor SDK lock-in.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────┐
│  Caller / AI Agent (MCP)       Autodesk APS / ACC Cloud  │
│  Door 1: Bearer JWT / API Key  Door 2: x-adsk-signature  │
└───────────────┬────────────────────────────┬─────────────┘
                │ POST /api/run              │ POST /api/webhook
                │ /api/webhooks, /api/status │ (sync, publish, version)
                ▼                            ▼
┌──────────────────────────────────────────────────────────┐
│  revilay (FastAPI + Uvicorn in a single Docker image)    │
│  • Two-Door Auth (OIDC/Entra JWT + Autodesk HMAC-SHA1)   │
│  • Webhook CRUD & ACC folder/model context resolution    │
│  • Infinite sync-loop guard (OSS state bucket)           │
│  • Async / sync WorkItem dispatch & status polling       │
└────────────────────────────┬─────────────────────────────┘
                             │ Python library calls
                             ▼
┌──────────────────────────────────────────────────────────┐
│  revire: revit-da-runner + revit-wire                    │
│  • Script/package/GitHub resolution & wheelhouse builder │
│  • Content-addressed SHA-256 OSS caching                 │
│  • ACC storage URN / Cloud Model resolution              │
│  • OmniScript AppBundle, Activity & WorkItem execution   │
└──────────────────────────────────────────────────────────┘
```

---

## Quickstart (Admin vs. Team)

### 1. Prerequisites (Once per Organization)
1. Create an [Autodesk Platform Services (APS)](https://aps.autodesk.com/myapps) application (`APS_CLIENT_ID` + `APS_CLIENT_SECRET`) with **Design Automation**, **Data Management**, **OSS**, and **Webhooks** APIs enabled.
2. Authorize the Client ID in **ACC Account Admin → Settings → Custom Integrations**.

### 2. Admin Setup Wizard (`revilay init`)
Generate a ready-to-deploy `.env` (including a compliant alphanumeric `APS_WEBHOOK_SECRET`), verify 2-legged OAuth, and register your HMAC secret across `US` and `EMEA`:

```bash
uvx revilay init
```

### 3. Try Locally in 60 Seconds (with Real ACC Webhooks)
Start `revilay` locally and expose an HTTPS tunnel so Autodesk Webhooks can reach your laptop:

```bash
docker compose up -d
# Expose localhost:8080 via Cloudflare Quick Tunnel (or ngrok http 8080):
cloudflared tunnel --url http://localhost:8080
```

### 4. Colleagues & AI Agents (Zero APS Credentials Needed)
Teammates only need the `REVILAY_BASE_URL` of your deployed container — authentication uses Microsoft Entra ID browser SSO (`Authorization: Bearer <token>`) or `REVILAY_API_KEY`:

```bash
# Test authentication & eligibility
REVILAY_BASE_URL=https://revilay.<company>.run.app uvx revilay whoami

# Run a Python script on an ACC Revit Cloud Model
REVILAY_BASE_URL=https://revilay.<company>.run.app uvx revilay run \
  -s my_script.py \
  -m "https://acc.autodesk.eu/docs/files/projects/..." \
  --sync

# Launch the MCP server for Claude Desktop, Cursor, or Antigravity
REVILAY_BASE_URL=https://revilay.<company>.run.app uvx --from revilay revilay-mcp
```

---

## Multi-Cloud Deployment (Same Container Image)

### Google Cloud Run
```bash
gcloud run deploy revilay \
  --image ghcr.io/fireschnupfen/revilay:latest \
  --platform managed \
  --region europe-west1 \
  --allow-unauthenticated \
  --port 8080 \
  --memory 1Gi \
  --timeout 900 \
  --env-vars-file .env
```

### Azure Container Apps (Consumption / Scale-to-Zero)
Click the **Deploy to Azure** button at the top of this README, or deploy [`deploy/azure/main.bicep`](deploy/azure/main.bicep) via CLI:
```bash
az deployment group create \
  --resource-group <your-rg> \
  --template-file deploy/azure/main.bicep \
  --parameters apsClientId="$APS_CLIENT_ID" apsClientSecret="$APS_CLIENT_SECRET"
```

### AWS Lambda (Container Image + Function URL)
`Dockerfile` includes the **AWS Lambda Web Adapter** extension (`/opt/extensions/lambda-adapter`), so the same image runs natively on AWS Lambda:
```bash
cd deploy/aws
sam build
sam deploy --guided
```

---

## HTTP API Endpoints

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /api/health` *(+ `/health`, `/healthz`)* | Public | Liveness/readiness check reporting `"service": "revilay"` and config status booleans. |
| `GET /api/whoami` | Door 1 | Verifies caller Bearer JWT / API key and `ALLOWED_USERS` / `ALLOWED_EMAIL_DOMAIN` eligibility. |
| `POST /api/run` | Door 1 | Executes `revit_da_runner.execute_pipeline(...)` (`wait`, `cli_args`, `force_cache`, `sync_with_central`, `download_result`). |
| `GET /api/status/{workitem_id}` | Door 1 | Polls APS WorkItem progress; returns `results.json` output and pre-signed S3 `resultDownloadUrl` on completion. |
| `GET /api/webhooks` | Door 1 | Lists active APS/ACC webhooks across `US` & `EMEA` (`2-legged` + `3-legged`). |
| `POST /api/webhooks` | Door 1 | Registers/updates `sync`, `publish`, `file_version`, or `custom` webhooks (`X-Forwarded-*` aware). |
| `DELETE /api/webhooks` | Door 1 | Deletes a single webhook (`hook_id`) or bulk-clears matching webhooks (`all=true` / `folder_or_url`). |
| `DELETE /api/webhooks/{hook_id}` | Door 1 | Deletes a single webhook by `hook_id`. |
| `POST /api/webhook` | Door 2 (HMAC) | Verifies raw-body `x-adsk-signature`, enforces OSS WorkItem sync-loop guard, and dispatches async DA runs (`202`). |
| `POST /api/tasks/refresh-token` | Door 1 | Interim HTTP hook for external cron jobs to keep 3-legged OAuth tokens alive in OSS before APS SSA lands. |
| `POST /api/tasks/bootstrap` | Door 1 | Idempotently bootstraps OSS buckets, `OmniScript` AppBundle/Activity, and APS Webhook HMAC secret. |

---

## Environment Variables

`revilay` uses cloud-neutral variable names while transparently falling back to legacy `aps-accelerator` (`AZURE_*`) variables:

| Purpose | Primary Name (`revilay`) | Legacy Fallback |
| :--- | :--- | :--- |
| APS Credentials | `APS_CLIENT_ID`, `APS_CLIENT_SECRET` | *(unchanged)* |
| APS Webhook HMAC Secret | `APS_WEBHOOK_SECRET` | *(unchanged)* |
| Enforce HMAC Signature | `REQUIRE_WEBHOOK_SIGNATURE` | *(unchanged)* |
| Public Service Base URL | `REVILAY_BASE_URL` | `AZURE_FUNCTION_URL` |
| Explicit Webhook Callback URL | `REVILAY_WEBHOOK_URL` | `AZURE_WEBHOOK_URL` |
| Door 1 OIDC / Entra Tenant ID | `ENTRA_TENANT_ID` | `AZURE_TENANT_ID` |
| Door 1 Static API Key | `REVILAY_API_KEY` (`x-api-key`) | `AZURE_FUNCTION_KEY` (`x-functions-key`) |
| Door 1 User Allowlist | `ALLOWED_USERS`, `ALLOWED_EMAIL_DOMAIN` | *(unchanged)* |
| Default Model / Script | `DEFAULT_TARGET_MODEL`, `DEFAULT_WEBHOOK_SCRIPT` | *(unchanged)* |
| Private GitHub Script Access | `GITHUB_TOKEN` | `GH_TOKEN` |
| Startup Self-Bootstrapping | `REVILAY_AUTO_BOOTSTRAP` | *(new)* |

---

## Local Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
revilay serve --reload
```
