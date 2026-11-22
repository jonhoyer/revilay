---
name: revilay-webhooks-and-runner
description: >-
  Use this skill whenever the user asks to run a Python script on a Revit model (an Autodesk
  Construction Cloud / ACC / Docs URL or OSS URN), or asks to list, create, update, or remove
  ACC / APS webhooks (such as triggering a script when a Revit Cloud Model is synchronized with
  Central, published, or when a file is uploaded to an ACC folder) via `revilay`.
---

# `revilay` — Webhooks & Remote Revit Runner

`revilay` is a cloud-agnostic HTTP API, ACC/APS webhook orchestrator, and MCP client powered by `revire` (`revit-da-runner` + `revit-wire`) for executing Python scripts inside **Autodesk Revit 2026** via APS Design Automation.

> **Writing a script on the fly?**
> Read the **[`revilay-revit-script-authoring`](../revilay-revit-script-authoring/SKILL.md)** skill to write Revit 2026 Python code on the fly and pass it directly as an inline code string in `script`!

---

## 1. Choosing How to Execute (MCP Tools vs. CLI / Python)

### Option A: `revilay` MCP Server Tools (Preferred if connected)
If the `revilay` MCP tools are available in your tool declarations, call them directly:
- `run_revit_script(script, model, extra_files=None, dependencies=None, sync_with_central=False, download_result=True, output_path=None, cli_args=None, force_cache=False)`
- `list_webhooks(region=None)`
- `add_revit_sync_webhook(model_url, script, sync_with_central=False, download_result=False, extra_files=None, dependencies=None, only_on_complete=True)`
- `add_revit_publish_webhook(model_url, script, sync_with_central=True, download_result=False, extra_files=None, dependencies=None, only_on_complete=True)`
- `add_file_version_webhook(folder_or_file_url, script, file_extension=None, specific_file_only=False, model=None, use_triggered_file_as="extra_file", sync_with_central=False, download_result=False, extra_files=None, dependencies=None)`
- `remove_webhook(hook_id, region=None)`
- `remove_all_webhooks(folder_or_file_url=None, event=None, region=None)`
- `check_auth_status()`

### Option B: CLI / Python Invocation (`revilay` / `revilay.mcp_server`)
Configure `REVILAY_BASE_URL` (e.g. `https://revilay.<company>.run.app`) in `.env` or environment variables. No local `APS_CLIENT_ID` or `APS_CLIENT_SECRET` is needed for callers — authentication uses Microsoft Entra ID SSO (`Authorization: Bearer <token>`) or `REVILAY_API_KEY` (`x-api-key`):

```bash
# Check authentication & eligibility against GET /api/whoami
revilay whoami

# Run a script on an ACC Cloud Model
revilay run -s my_script.py -m "https://acc.autodesk.eu/docs/files/projects/..." --sync
```

---

## 2. Common Workflows

1. **List active webhooks:** Call `list_webhooks()` and present `hookId`, `system`/`event`, `region` (`US` or `EMEA`), `scope.folder`, `filter`, and `hookAttribute`.
2. **Trigger on Revit Cloud Model Sync (`adsk.c4r` / `model.sync`):** Call `add_revit_sync_webhook(model_url=..., script=..., sync_with_central=...)`. (`revilay` automatically guards against infinite re-trigger loops via OSS WorkItem tracking when `sync_with_central=True`.)
3. **Trigger on Revit Cloud Model Publish (`adsk.c4r` / `model.publish`):** Call `add_revit_publish_webhook(model_url=..., script=..., sync_with_central=True)`.
4. **Trigger on ACC File Upload / New Version (`data` / `dm.version.added`):** Call `add_file_version_webhook(folder_or_file_url=..., script=..., file_extension=".ifc", use_triggered_file_as="extra_file", model=...)`.
5. **Remove webhooks:** Call `remove_webhook(hook_id)` for a single hook or `remove_all_webhooks(folder_or_file_url=..., event=...)` for bulk cleanup.
