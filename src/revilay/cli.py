"""
Unified CLI entrypoint (`revilay`) providing:
  - `revilay init`     : Interactive admin setup wizard (validates APS OAuth, generates compliant
                         alphanumeric `APS_WEBHOOK_SECRET`, optionally bootstraps APS, writes `.env`,
                         and prints Cloud Run / Container Apps / AWS Lambda deploy commands).
  - `revilay serve`    : Run the FastAPI + Uvicorn HTTP service locally.
  - `revilay run`      : Invoke a remote `revilay` endpoint (`revilay.client`).
  - `revilay whoami`   : Test Door 1 authentication against `GET /api/whoami`.
  - `revilay webhooks` : Manage APS/ACC webhooks (`revilay.webhooks`).
  - `revilay mcp`      : Launch the MCP server (`revilay.mcp_server`).
"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import string
import sys
from typing import Optional

from revit_da_runner import get_access_token

from . import __version__, bootstrap, client, config, mcp_server, webhooks

ALPHANUMERIC_ALPHABET = string.ascii_letters + string.digits


def generate_alphanumeric_secret(length: int = 40) -> str:
    """Generate a cryptographically random strictly alphanumeric secret (`[A-Za-z0-9]`)."""
    return "".join(secrets.choice(ALPHANUMERIC_ALPHABET) for _ in range(length))


def run_init_wizard(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="revilay init",
        description="Interactive setup wizard to configure APS credentials, generate secrets, and prepare cloud deployment.",
    )
    parser.add_argument("--client-id", help="Autodesk APS Client ID.")
    parser.add_argument("--client-secret", help="Autodesk APS Client Secret.")
    parser.add_argument("--webhook-secret", help="Explicit alphanumeric APS_WEBHOOK_SECRET (auto-generated if omitted).")
    parser.add_argument("--entra-tenant-id", help="Optional Microsoft Entra Tenant ID for Door 1 SSO.")
    parser.add_argument("--allowed-domain", help="Optional ALLOWED_EMAIL_DOMAIN (e.g. yourcompany.com).")
    parser.add_argument("--generate-api-key", action="store_true", help="Also generate a random REVILAY_API_KEY.")
    parser.add_argument("--env-file", default=".env", help="Destination .env file path (default: .env).")
    parser.add_argument("--skip-verify", action="store_true", help="Skip live 2-legged OAuth verification against Autodesk.")
    parser.add_argument("--register-secret", action="store_true", help="Register APS_WEBHOOK_SECRET with Autodesk immediately.")
    parser.add_argument("--bootstrap-da", action="store_true", help="Also ensure OmniScript AppBundle & Activity on APS.")
    parser.add_argument("--non-interactive", action="store_true", help="Do not prompt on stdin; use flags/env only.")
    args = parser.parse_args(argv)

    config.load_env(args.env_file)
    existing_cid, existing_csecret = config.get_aps_credentials()

    cid = (args.client_id or existing_cid or "").strip()
    csecret = (args.client_secret or existing_csecret or "").strip()

    print(f"=== revilay v{__version__} — Admin Setup Wizard ===\n")

    if not args.non_interactive:
        default_hint = f" [{cid[:6]}...]" if cid else ""
        entered_cid = input(f"1. Autodesk APS_CLIENT_ID{default_hint}: ").strip()
        if entered_cid:
            cid = entered_cid

        secret_hint = " [press Enter to keep existing]" if csecret else ""
        entered_secret = getpass.getpass(f"2. Autodesk APS_CLIENT_SECRET{secret_hint}: ").strip()
        if entered_secret:
            csecret = entered_secret

    if not cid or not csecret:
        print("Error: Both APS_CLIENT_ID and APS_CLIENT_SECRET are required.", file=sys.stderr)
        return 1

    os.environ["APS_CLIENT_ID"] = cid
    os.environ["APS_CLIENT_SECRET"] = csecret

    if not args.skip_verify:
        print("\nVerifying 2-legged OAuth credentials against Autodesk APS...")
        try:
            get_access_token(cid, csecret)
        except Exception as exc:
            print(f"Error: Failed to authenticate with Autodesk APS: {exc}", file=sys.stderr)
            return 1

    webhook_secret = (args.webhook_secret or config.get_webhook_secret() or "").strip()
    if not webhook_secret or not webhook_secret.isalnum():
        webhook_secret = generate_alphanumeric_secret(40)
        print("Generated compliant alphanumeric APS_WEBHOOK_SECRET (40 chars).")
    os.environ["APS_WEBHOOK_SECRET"] = webhook_secret

    entra_tid = (args.entra_tenant_id or config.get_entra_tenant_id() or "").strip()
    allowed_domain = (args.allowed_domain or config.get_allowed_email_domain() or "").strip()
    api_key = config.get_api_key()

    if not args.non_interactive:
        tid_default = f" [{entra_tid}]" if entra_tid else " [optional, Enter to skip]"
        entered_tid = input(f"3. Microsoft ENTRA_TENANT_ID for Door 1 SSO{tid_default}: ").strip()
        if entered_tid:
            entra_tid = entered_tid

        dom_default = f" [{allowed_domain}]" if allowed_domain else " [optional, Enter to skip]"
        entered_dom = input(f"4. ALLOWED_EMAIL_DOMAIN (e.g. company.com){dom_default}: ").strip().lstrip("@")
        if entered_dom:
            allowed_domain = entered_dom

        if not api_key and not args.generate_api_key:
            gen_key_ans = input("5. Generate a static REVILAY_API_KEY for CLI/CI callers? [y/N]: ").strip().lower()
            if gen_key_ans in ("y", "yes"):
                api_key = generate_alphanumeric_secret(40)

    if args.generate_api_key and not api_key:
        api_key = generate_alphanumeric_secret(40)

    do_register_secret = args.register_secret
    if not args.non_interactive and not args.skip_verify and not do_register_secret:
        reg_ans = input("6. Register APS_WEBHOOK_SECRET with Autodesk APS (US & EMEA) right now? [Y/n]: ").strip().lower()
        do_register_secret = reg_ans in ("", "y", "yes")

    if do_register_secret and not args.skip_verify:
        webhooks.configure_webhook_secret(secret_token=webhook_secret)

    if args.bootstrap_da and not args.skip_verify:
        bootstrap.bootstrap_aps(ensure_da=True, ensure_webhook_secret=False)

    env_lines = [
        "# Generated by `revilay init`",
        f"APS_CLIENT_ID={cid}",
        f"APS_CLIENT_SECRET={csecret}",
        f"APS_WEBHOOK_SECRET={webhook_secret}",
        "REQUIRE_WEBHOOK_SIGNATURE=true",
        "REVILAY_AUTO_BOOTSTRAP=true",
    ]
    if entra_tid:
        env_lines.append(f"ENTRA_TENANT_ID={entra_tid}")
    if allowed_domain:
        env_lines.append(f"ALLOWED_EMAIL_DOMAIN={allowed_domain}")
    if api_key:
        env_lines.append(f"REVILAY_API_KEY={api_key}")

    env_path = os.path.abspath(args.env_file)
    with open(env_path, "w", encoding="utf-8") as f:
        f.write("\n".join(env_lines) + "\n")

    print(f"\nWrote configuration to: {env_path}")
    print("\n=== Ready-to-Run Deployment Options ===")
    print("  • Local Docker (60s test):")
    print("      docker compose up -d")
    print("  • Google Cloud Run:")
    print(
        "      gcloud run deploy revilay --image ghcr.io/fireschnupfen/revilay:latest "
        "--allow-unauthenticated --port 8080 --env-vars-file .env"
    )
    print("  • Azure Container Apps:")
    print(
        "      az deployment group create -g <resource-group> -f deploy/azure/main.bicep "
        f"-p apsClientId={cid} apsClientSecret='<secret>' apsWebhookSecret={webhook_secret}"
    )
    print("  • AWS Lambda (Container Image + Function URL):")
    print("      cd deploy/aws && sam build && sam deploy --guided")
    return 0


def run_serve(argv: Optional[list[str]] = None) -> None:
    import uvicorn

    parser = argparse.ArgumentParser(prog="revilay serve", description="Start the revilay FastAPI HTTP server.")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"), help="Bind host (default: 0.0.0.0).")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")), help="Bind port (default: 8080).")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload for development.")
    args = parser.parse_args(argv)

    config.load_env()
    uvicorn.run("revilay.app:app", host=args.host, port=args.port, reload=args.reload)


def cli_main(argv: Optional[list[str]] = None) -> None:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    if not raw_argv or raw_argv[0] in ("-h", "--help"):
        parser = argparse.ArgumentParser(
            prog="revilay",
            description="revilay — Cloud-agnostic APS Design Automation & ACC Webhooks service + remote client.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""Subcommands:
  revilay init        Interactive setup wizard (.env + APS secret registration + deploy commands)
  revilay serve       Start the FastAPI + Uvicorn HTTP server
  revilay run         Run a Revit Python script via a hosted revilay endpoint
  revilay whoami      Verify Door 1 authentication against GET /api/whoami
  revilay webhooks    List, add, or remove APS / ACC webhooks
  revilay mcp         Start the Model Context Protocol (MCP) stdio server""",
        )
        parser.add_argument("--version", action="version", version=f"revilay {__version__}")
        parser.parse_args(raw_argv)
        return

    if raw_argv[0] == "--version":
        print(f"revilay {__version__}")
        return

    cmd, rest = raw_argv[0].lower(), raw_argv[1:]
    if cmd == "init":
        sys.exit(run_init_wizard(rest))
    elif cmd == "serve":
        run_serve(rest)
    elif cmd == "run":
        client.cli_main(rest)
    elif cmd in ("whoami", "test-auth"):
        client.cli_main(["--whoami", *rest])
    elif cmd in ("webhooks", "webhook"):
        webhooks.cli_main(rest)
    elif cmd == "mcp":
        mcp_server.main(rest)
    else:
        print(f"Unknown subcommand '{raw_argv[0]}'. Run `revilay --help` for usage.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    cli_main()
