# `revilay` — Unified Architecture, Autodesk RBAC & Security Plan

> **Goal:** Provide a stateless, cloud-agnostic Dockerized service, CLI, and MCP server powered by [`revire`](https://github.com/fireschnupfen/revire) (`revit-da-runner` + `revit-wire`) that runs unmodified on **Google Cloud Run**, **Azure Container Apps**, and **AWS Lambda** — secured end-to-end by **100% Autodesk-native authentication, ACC Project Administrator RBAC, and production-grade safety guardrails**.

---

## 1. Architectural Overview

### Separation of Responsibilities (`revire` vs. `revilay`)

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Project Admin / AI Agent (MCP)           Autodesk APS / ACC Cloud   │
│  Door 1: Autodesk 3LO Bearer JWT          Door 2: x-adsk-signature   │
│  (+ x-api-key for headless cron tasks)    (Fail-closed HMAC + Replay)│
└──────────────────┬───────────────────────────────────┬───────────────┘
                   │ /api/auth/*, /api/run             │ POST /api/webhook
                   │ /api/webhooks, /api/status        │ (sync, publish, version)
                   ▼                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│  revilay (FastAPI + Uvicorn in a single non-root Docker image)       │
│  • Stateless Autodesk OAuth Relay (/api/auth/login, callback, refresh│
│  • Single-Rule ACC RBAC: Active Project Admin on target project      │
│  • Flexible GitHub Script Modes (auto_latest vs. pinned_commit SHA)  │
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

### Core Design Principles
1. **Zero Cloud-Host or External IdP Lock-In:** No `azure-functions`, `mangum`, `boto3`, `google-cloud-*`, or Microsoft Entra ID / Graph code. Both the runtime (`FastAPI` + `uvicorn`) and identity layer (**Autodesk APS OAuth + ACC Admin API**) work identically on AWS, GCP, and Azure.
2. **Work *With* Autodesk's Permission Model (Single-Rule RBAC):**
   - Both `/api/webhooks` and `/api/run` require the caller to be an **active Project Administrator (`accessLevels.projectAdmin == true`) on that specific ACC project**.
   - Regular project collaborators, former employees removed from the project, and external accounts are rejected with `403 Forbidden`.
   - No artificial Hub Admin override: in ACC, when a Hub Admin joins a project, ACC automatically makes them a Project Admin. Requiring them to join the project first respects Autodesk's native visibility/audit design and keeps authorization to **one single ACC API check**.
3. **One Container Image Everywhere:** A single non-root `Dockerfile` (`USER 10001:10001`) listening on `0.0.0.0:${PORT:-8080}`, including the 1-line **AWS Lambda Web Adapter** extension so the exact same image scales to zero on Cloud Run, Azure Container Apps, and AWS Lambda.
4. **Delegate Revit Execution to `revire`:** All Revit script packaging, dependency wheelhouse building, OSS caching, and Design Automation WorkItem orchestration are delegated directly to `revit_da_runner`.

---

## 2. Repository Layout (`revilay`)

```text
revilay/
├── IMPLEMENTATION_PLAN.md
├── DEPLOYMENT_AND_SHIPPING.md
├── README.md
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .gitignore
├── .env.example
├── .github/workflows/
│   ├── ci.yml                  # Automated pytest suite
│   └── release.yml             # Builds OmniScript.bundle.zip from revire & publishes GHCR image
├── .agents/
│   ├── plugins/revilay/        # Zero-dependency standalone MCP plugin
│   └── skills/                 # revilay-webhooks-and-runner & revilay-revit-script-authoring
├── deploy/
│   ├── azure/                  # main.bicep + azuredeploy.json (Container Apps, scale-to-zero)
│   ├── gcp/                    # service.yaml (Cloud Run, scale-to-zero)
│   ├── aws/                    # template.yaml + Dockerfile (Lambda Function URL, scale-to-zero)
│   └── self-hosted/            # docker-compose.yml + Caddyfile (On-prem server w/ auto Let's Encrypt TLS)
├── src/revilay/
│   ├── __init__.py
│   ├── app.py                  # FastAPI app, middlewares & HTTP route handlers
│   ├── config.py               # Settings, fail-closed defaults & legacy env var fallbacks
│   ├── oauth_relay.py          # Stateless HMAC-signed Autodesk OAuth relay (/api/auth/*)
│   ├── auth.py                 # Door 1 (Autodesk JWT + /userinfo + API key) & Door 2 (HMAC)
│   ├── acc_authz.py            # Single-rule ACC Project Admin check & WorkItem ownership
│   ├── security.py             # 1 MB body cap, Security Headers, SSRF URL guard & Replay dedup
│   ├── audit.py                # Structured JSON audit logger with X-Request-ID correlationId
│   ├── bootstrap.py            # Zero-touch APS bucket, AppBundle/Activity & HMAC secret setup
│   ├── sync_guard.py           # OSS-backed infinite sync-loop guard for model.sync
│   ├── webhooks.py             # APS/ACC webhook manager (pin_commit support) + CLI
│   ├── client.py               # Remote client SDK & CLI (`revilay run` / `revilay login`)
│   ├── mcp_server.py           # Standalone Python stdlib MCP server (`revilay-mcp`)
│   └── cli.py                  # Unified `revilay` CLI (`init`, `login`, `serve`, `run`, `webhooks`, `mcp`)
└── tests/
    ├── conftest.py
    ├── test_autodesk_auth_and_oauth_relay.py
    ├── test_acc_rbac.py
    ├── test_webhooks_api.py
    ├── test_run_and_status.py
    ├── test_sync_guard.py
    ├── test_security_hardening.py
    └── test_client_and_cli.py
```

---

## 3. HTTP API Contract & Authorization Matrix

| Method & Path | Auth & RBAC Requirement | Purpose |
| :--- | :--- | :--- |
| `GET /api/health` *(+ `/health`, `/healthz`)* | Public | Liveness/readiness check reporting `"service": "revilay"` and configuration booleans. |
| `GET /api/auth/login` | Public | Initiates browser Autodesk 3LO login (`openid user-profile:read data:read`) with stateless HMAC-signed `state`. |
| `GET /api/auth/callback` | Public (HMAC `state`) | Verifies `state`, exchanges `code` via server `APS_CLIENT_SECRET`, and posts token to `http://127.0.0.1:<port>/callback`. |
| `POST /api/auth/refresh` | Public (Read-only scope guard) | Refreshes caller's Autodesk 3LO token via server `APS_CLIENT_SECRET`, enforcing read-only scopes. |
| `GET /api/whoami` | Door 1 (Autodesk Identity) | Verifies caller's Autodesk Bearer token (`client_id` match + `email_verified == true`) and returns `sub`, `email`, `name`. |
| `POST /api/run` | Door 1 + **Project Admin** on target model's project | Validates URLs against SSRF, checks `projectAdmin == true`, executes `revit_da_runner.execute_pipeline(...)` (`wait`, `cli_args`, `force_cache`), and records `workitem_id -> (caller.sub, project_id)`. |
| `GET /api/status/{workitem_id}` | Door 1 + Submitting `caller.sub` *(or Project Admin)* | Polls WorkItem progress; returns `results.json` output and pre-signed S3 `resultDownloadUrl`. |
| `GET /api/webhooks` | Door 1 + **Project Admin** (filtered) | Lists active webhooks across `US` & `EMEA`, filtered concurrently to **only** projects where caller is `projectAdmin`. |
| `POST /api/webhooks` | Door 1 + **Project Admin** on target project | Registers/updates `sync`, `publish`, `file_version`, or `custom` webhooks (`X-Forwarded-*` callback auto-derivation, `pin_commit` support, stores `projectId` in `hookAttribute`). |
| `DELETE /api/webhooks` *(+ `/{hook_id}`)* | Door 1 + **Project Admin** on hook's project | Verifies `projectAdmin == true` on the webhook's `projectId` before deleting single or bulk hooks. |
| `POST /api/webhook` | Door 2 (Fail-Closed HMAC + Anti-Replay) | Verifies raw-body `x-adsk-signature`, enforces timestamp freshness + `sha256(raw_body)` replay dedup + `sync_guard`, and submits async WorkItem (`202`). |
| `POST /api/tasks/refresh-token` | `REVILAY_API_KEY` (`x-api-key`) | Protected endpoint for external cron jobs to keep the server's 3LO `sync_with_central` token alive until APS SSA is used. |
| `POST /api/tasks/bootstrap` | `REVILAY_API_KEY` (`x-api-key`) | Idempotently ensures OSS buckets, `OmniScript` AppBundle/Activity, and US/EMEA webhook HMAC token. |

---

## 4. Detailed Authentication, RBAC & Script Update Design

### 4.1 Door 1 — Autodesk Identity Verification & Confused-Deputy Protection
1. **Stateless OAuth Relay (`oauth_relay.py`):**
   - Colleagues never need `APS_CLIENT_SECRET` locally, and only **one** Callback URL (`https://<revilay-host>/api/auth/callback`) is registered on the APS application.
   - Redirects from `/api/auth/callback` are strictly hardcoded to `http://127.0.0.1:{port}/callback` (`1024 <= port <= 65535`) verified by an expiring HMAC-SHA256 signature.
2. **Bearer Token Validation (`auth.py`):**
   - Inspects the Autodesk JWT payload: verifies `exp > now` and **`claims["client_id"] == APS_CLIENT_ID`** (or optional `APS_PUBLIC_CLIENT_ID`), preventing third-party APS applications from replaying user tokens against `revilay`.
   - Verifies the token against `GET https://api.aps.autodesk.com/userinfo`, requiring `email_verified is True` and caching `(sub, email, name, expires_at)` by `sha256(token)` (5-minute TTL).

### 4.2 Single-Rule ACC Project Admin Check (`acc_authz.py`)
- Requests `account:read` alongside existing 2-legged scopes on the server's `APS_CLIENT_ID`.
- Calls `GET https://developer.api.autodesk.com/construction/admin/v1/projects/{project_id}/users?filter[email]={caller_email}` with `Region: EMEA` or `Region: US` (stripping any `b.` prefix from `project_id`), cached 5 minutes per `(project_id, email)`.
- Requires `status == "active"` and `accessLevels.projectAdmin is True` (plus optional `APS_HUB_ID` pinning if configured).
- Returns a clear `403` message if a Hub Admin hasn't joined the project yet: *"User '<email>' is not an active Project Administrator on ACC project '<project_id>'. (If you are an ACC Hub/Account Admin, join this project in ACC first to activate Project Admin access.)"*

### 4.3 Flexible GitHub Script Update Modes (`pin_commit`)
Supports any public or token-accessible HTTPS GitHub repository with an explicit per-webhook decision:
1. **`pin_commit=False` (`auto_latest`, default `--auto-update`):** Keeps the repository/branch URL as provided so verified fixes pushed to a central repository automatically update every subscribed project with zero webhook maintenance.
2. **`pin_commit=True` (`pinned_commit` / `--pin-commit`):** Resolves the repository's current 40-char Git commit SHA at registration time via `revit_wire.packaging.resolve_github_commit_sha(...)` and rewrites the stored webhook URL to that immutable SHA (`https://github.com/owner/repo/tree/<40-char-sha>/...`).
3. Exposed across `POST /api/webhooks`, `revilay-webhooks`, MCP tools, and documented in `.agents/skills/revilay-webhooks-and-runner/SKILL.md` so users weigh the trade-off before creating a webhook.

---

## 5. State-of-the-Art Production Security Hardening

| Layer | Threat Mitigated | Implementation |
| :--- | :--- | :--- |
| **Door 2 Fail-Closed & Anti-Replay** | Unsigned webhook injection; replay of captured `x-adsk-signature` payloads | `REQUIRE_WEBHOOK_SIGNATURE=true` by default (only bypassed via explicit `REVILAY_ALLOW_UNSIGNED_WEBHOOKS=true` in local dev); `WEBHOOK_MAX_AGE_SECONDS=600` timestamp check + 24h `sha256(raw_body)` delivery deduplication (memory + OSS). |
| **SSRF & Payload Size Caps** | Cloud metadata (`169.254.169.254`) credential theft; memory-exhaustion DoS | `1 MB` ASGI `MaxBodySizeMiddleware` (`413 Payload Too Large`) + `validate_safe_https_url` enforcing `https://` and blocking DNS resolutions to loopback, private, link-local, multicast, and cloud-metadata IPs on `script`, `extra_files`, `on_complete_url`, and `callback_url`. |
| **Error & Header Hygiene + Audit** | Stack-trace leakage; missing forensic audit trail | Strip `traceback` from production `500` responses (`EXPOSE_ERROR_DETAILS=false` default); attach `X-Request-ID` (`correlationId`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`; emit structured JSON audit logs (`revilay.audit`). |
| **Container & Supply Chain** | Root container privilege escalation; mutable upstream library drift | Run `uvicorn` as non-root `USER 10001:10001` (`HOME=/tmp`, `OMNI_HEADLESS=1`, null `keyring`); pin `revire` Git commit SHA in `pyproject.toml`. |
| **Cloud Cost & Secret Isolation** | L7 "Denial of Wallet" autoscaling floods; over-privileged backend tokens | Hard instance caps across Azure (`maxReplicas: 5`), GCP (`maxScale: "5"`), and AWS (`ReservedConcurrentExecutions: 5`); Secret Manager / Key Vault references; Cloudflare WAF rate-limiting + least-privilege APS SSA / bot account guidance in `README.md`. |

---

## 6. Environment Variables Reference

| Purpose | Variable Name | Default / Notes |
| :--- | :--- | :--- |
| APS Credentials | `APS_CLIENT_ID`, `APS_CLIENT_SECRET` | Required on server (store secret in Cloud Secret Manager). |
| Optional Pin to Single ACC Hub | `APS_HUB_ID` | Optional extra guard alongside ACC Custom Integration boundary. |
| APS Webhook HMAC Secret | `APS_WEBHOOK_SECRET` | Strictly alphanumeric (`[A-Za-z0-9]+`); generated by `revilay init`. |
| Fail-Closed HMAC Enforcement | `REQUIRE_WEBHOOK_SIGNATURE` | **`true`** (default). |
| Webhook Replay Freshness | `WEBHOOK_MAX_AGE_SECONDS` | `600` (10 minutes) + 24h `sha256(raw_body)` dedup. |
| Public Service Base URL | `REVILAY_BASE_URL` | Fallback: `AZURE_FUNCTION_URL`. |
| Explicit Webhook Callback URL | `REVILAY_WEBHOOK_URL` | Auto-derived from `REVILAY_BASE_URL` or `X-Forwarded-*` headers. |
| Headless Task / Cron API Key | `REVILAY_API_KEY` | Protects `/api/tasks/*` (`x-api-key` header). |
| Max Request Payload Size | `MAX_REQUEST_BODY_BYTES` | `1048576` (1 MB). |
| Dev Error Tracebacks | `EXPOSE_ERROR_DETAILS` | `false` (default). |
| Startup APS Self-Bootstrap | `REVILAY_AUTO_BOOTSTRAP` | `false` (`true` in cloud deploy templates). |
| Private GitHub Script Access | `GITHUB_TOKEN` | Fallback: `GH_TOKEN`. |

---

## 7. Verification Suite (`tests/`)

1. **`test_autodesk_auth_and_oauth_relay.py`**: Stateless `/api/auth/login` → `/api/auth/callback` HMAC state verification, `127.0.0.1`-only redirect check, `/api/auth/refresh` read-only scope guard, Confused-Deputy `client_id` mismatch (`403`), and `/userinfo` `email_verified` enforcement + TTL caching.
2. **`test_acc_rbac.py`**: Active `projectAdmin` allowed on Project A (`201`/`200`) and rejected on Project B (`403`) across US & EMEA `Region` headers; Collaborator (`projectAdmin=False`) and unjoined Hub Admin rejected with actionable `403` hint on both `/api/webhooks` and `/api/run`; filtered `GET /api/webhooks`; and `workitem_id` caller ownership on `GET /api/status/{id}`.
3. **`test_webhooks_api.py`**: Both `pin_commit=False` (`auto_latest`) and `pin_commit=True` (`pinned_commit` rewriting GitHub URL to 40-char SHA) modes, plus `X-Forwarded-*` callback URL derivation and `POST /api/webhook` routing.
4. **`test_run_and_status.py` & `test_sync_guard.py`**: Sync/async `/api/run`, `cli_args` & `force_cache` forwarding, `/api/status/{id}` polling, `/api/tasks/*` API-key protection, and OSS WorkItem sync-loop state machine.
5. **`test_security_hardening.py`**: Fail-closed HMAC default, stale timestamp + `sha256(raw_body)` replay deduplication, `413` over-1MB payload cap, SSRF blocking of `http://` and `169.254.169.254` / private IPs, `500` traceback stripping + `X-Request-ID` / security headers, and structured JSON audit log emission.
6. **`test_client_and_cli.py`**: `revilay init`, Autodesk OAuth client token refresh/login helpers, and standalone MCP JSON-RPC `stdio` server.
