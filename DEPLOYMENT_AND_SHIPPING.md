# `revilay` — Deployment, Distribution & Shipping Strategy

> Companion note to [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md) capturing how to package and distribute `revilay` so another developer or BIM/VDC team can replicate the setup in ~5 minutes with minimal friction.

---

## 1. The Unavoidable Minimum vs. What We Automate Away

Whenever Autodesk Platform Services (APS) Webhooks and ACC Cloud Models are involved, two things **must** be done once per organization by the adopter:
1. **Autodesk Setup:** Create an APS Application (`APS_CLIENT_ID` + `APS_CLIENT_SECRET`) with Design Automation, Data Management, OSS, and Webhooks APIs enabled, and authorize that Client ID in **ACC Account Admin → Settings → Custom Integrations**.
2. **Public HTTPS Host:** Host a container instance with a public HTTPS URL (since Autodesk Webhooks pushes events outbound over the public internet).

**Everything else should require zero manual work from the user** — no cloning repos, no installing the `.NET` SDK to build `OmniScript`, no local `docker build`, and no manual `webhooks.py set-secret` commands.

---

## 2. Pre-Built Public Image on GHCR (`ghcr.io`)

Set up a GitHub Actions release workflow (`.github/workflows/release.yml`) that:
1. Fetches/builds the compiled `OmniScript.bundle.zip` from [`revire`](https://github.com/fireschnupfen/revire) and bakes it into the container image (`OMNISCRIPT_BUNDLE_PATH=/app/data/OmniScript.bundle.zip`).
2. Builds the multi-cloud `Dockerfile` (including the 1-line AWS Lambda Web Adapter extension).
3. Publishes versioned + `latest` tags to **GitHub Container Registry** (`ghcr.io/<owner>/revilay:latest`).

**Why this matters:**
- Adopters never need Docker, Git, Python, or `.NET` installed locally to deploy the server.
- **Google Cloud Run** and **Azure Container Apps** can pull directly from a public `ghcr.io` image URL without requiring the user to create or pay for their own container registry.

---

## 3. Zero-Touch APS Self-Bootstrapping

Instead of requiring users to run setup scripts before their first webhook or `/api/run` call, `revilay` can **idempotently self-bootstrap** (either lazily on first request with an in-memory completion flag, or via an optional startup hook):
- **Webhook HMAC Token:** If `APS_WEBHOOK_SECRET` is configured in environment variables, verify/register it against `POST /webhooks/v1/tokens` across `US` and `EMEA` regions automatically.
- **Design Automation Infrastructure:** Automatically ensure the `OmniScript` AppBundle (`+prod` alias), `OmniScriptActivity` (`+prod` alias), and OSS buckets exist on the user's APS account using the baked-in `OmniScript.bundle.zip`.

---

## 4. One-Click Buttons & Thin Cloud Templates (`deploy/`)

Ship a small `deploy/` directory in the repository so users don't have to look up cloud-specific ingress or environment flags:

```text
deploy/
├── azure/
│   ├── main.bicep              # Consumption Container App + Environment pulling ghcr.io image
│   └── azuredeploy.json        # Compiled ARM template powering the "Deploy to Azure" README button
├── gcp/
│   └── service.yaml            # Cloud Run Knative service manifest ("Run on Google Cloud" button)
├── aws/
│   └── template.yaml           # AWS SAM template (ECR mirror + Lambda Function URL)
└── self-hosted/
    ├── docker-compose.yml      # Production stack: read-only revilay + Caddy 2 reverse proxy
    ├── Caddyfile               # Automatic Let's Encrypt TLS + HSTS + 1 MB body cap
    └── .env.example            # Self-hosted domain & APS template
```

### Per-Cloud Experience
- **Microsoft Azure ("Deploy to Azure" README Button):**
  Opens a guided form directly in the Azure Portal prompting for `APS_CLIENT_ID` and `APS_CLIENT_SECRET` (plus optional `APS_HUB_ID`). The template auto-generates a compliant alphanumeric `APS_WEBHOOK_SECRET`, deploys a scale-to-zero Consumption **Azure Container App** from `ghcr.io`, and outputs the live `REVILAY_BASE_URL`. Zero CLI required.
- **Google Cloud ("Run on Google Cloud" Button + 1-Liner):**
  Either click the Cloud Shell button or run a single `gcloud run deploy revilay --image ghcr.io/<owner>/revilay:latest --allow-unauthenticated ...` command.
- **AWS Lambda (`sam deploy --guided`):**
  *Platform quirk:* AWS Lambda requires container images to reside in Amazon ECR in the user's AWS account (it cannot pull directly from `ghcr.io`). Providing a 30-line AWS SAM `template.yaml` (with a 2-line local `Dockerfile` `FROM ghcr.io/<owner>/revilay:latest`) lets `sam build && sam deploy --guided` mirror the image to ECR and create the HTTPS **Lambda Function URL** automatically.

---

## 5. Two-Persona Packaging: Admin vs. Team (`PyPI` + `uvx`)

One of the strongest adoption advantages of `revilay` is that **only one admin per company ever sets up APS or deploys the container**; everyone else just consumes the endpoint.

### Persona A: The Admin (`uvx revilay init`)
Publish `revilay` to PyPI with an interactive setup helper (`uvx revilay init`):
1. Prompts for `APS_CLIENT_ID` and `APS_CLIENT_SECRET` and immediately tests 2-legged OAuth against Autodesk.
2. Generates a valid alphanumeric `APS_WEBHOOK_SECRET` (avoiding symbols/hyphens that Autodesk's `/webhooks/v1/tokens` rejects) and an optional `REVILAY_API_KEY`.
3. Optionally registers the HMAC secret and `OmniScript` AppBundle right away.
4. Writes a ready-to-use `.env` file and prints copy-paste deploy commands for Azure, Cloud Run, or AWS.

### Persona B: Colleagues & AI Agents (`uvx revilay-mcp` / Plugin)
- Teammates never touch `APS_CLIENT_ID`, `APS_CLIENT_SECRET`, Docker, or cloud consoles.
- They install the lightweight MCP server / CLI (`uvx --from revilay revilay-mcp` or an agent plugin) configured with just `REVILAY_BASE_URL=https://revilay.<company>...`.
- Authentication & authorization happen natively via **Autodesk 3-Legged OAuth SSO** (`/api/auth/login` → `Authorization: Bearer <token>`), automatically verifying that the caller is an active **ACC Project Administrator** on the target project.

---

## 6. "Try Locally in 60 Seconds" Mode

Before someone commits to deploying into a company cloud account, let them test real ACC webhooks on their laptop:
- Ship a minimal `docker-compose.yml` reading `.env` and exposing `localhost:8080`.
- Document a 1-command temporary HTTPS tunnel (e.g. `cloudflared tunnel --url http://localhost:8080`, `ngrok http 8080`, or VS Code Port Forwarding) so they can register a real ACC sync/publish webhook pointing to their local container, sync a test model in Revit, and watch it trigger Design Automation end-to-end.
