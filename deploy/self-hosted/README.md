# Self-Hosted Deployment (`deploy/self-hosted/`)

Run `revilay` on your own company Linux or Windows Server VM with **zero external cloud providers** (no AWS, Azure, Google Cloud, or Cloudflare required).

This stack pairs the official `ghcr.io/fireschnupfen/revilay:latest` image (mounted with a read-only root filesystem and `no-new-privileges`) with **[Caddy 2](https://caddyserver.com/)** on an isolated internal Docker bridge network:
- **Port `8080` is never exposed on the host** — all external traffic enters via Caddy over HTTPS (`443`).
- **Automatic Let's Encrypt TLS** provisioning & zero-downtime certificate renewal.
- **Built-in Edge & Application Guards:** 1 MB payload cap at Caddy + per-IP token-bucket rate limiting (`RATE_LIMIT_PER_MINUTE=120`), fail-closed HMAC + replay protection, and ACC Project Administrator RBAC inside `revilay`.

---

## 3-Step Setup

1. **Point DNS & Firewall:**
   - Create a DNS `A` record (e.g. `revilay.yourcompany.com`) pointing to your server's public IP.
   - Allow inbound TCP **`80`** (ACME HTTP-01 challenge / HTTPS redirect) and **`443`** on your firewall.
2. **Generate `.env`:**
   ```bash
   cp .env.example .env
   # Or run `uvx revilay init --env-file .env` and add REVILAY_DOMAIN + ACME_EMAIL
   ```
   Register `https://revilay.yourcompany.com/api/auth/callback` as the Callback URL on your APS Application.
3. **Start the Stack:**
   ```bash
   docker compose up -d
   ```
   Verify readiness at `https://revilay.yourcompany.com/api/health`.
