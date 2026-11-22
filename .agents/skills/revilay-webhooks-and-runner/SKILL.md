---
name: revilay-webhooks-and-runner
description: >-
  Use this skill whenever the user asks to run a Python script on a Revit model (an Autodesk
  Construction Cloud / ACC / Docs URL), or asks to list, create, update, or remove ACC / APS
  webhooks (such as triggering a script when a Revit Cloud Model is synchronized with Central,
  published, or when a file is uploaded to an ACC folder) via `revilay`.
---

# `revilay` — Webhooks & Remote Revit Runner

`revilay` is a cloud-agnostic HTTP API, ACC/APS webhook orchestrator, and MCP client powered by `revire` (`revit-da-runner` + `revit-wire`) for executing Python scripts inside **Autodesk Revit 2026** via APS Design Automation.

> **Writing a script on the fly?**
> Read **[`revilay-revit-script-authoring`](../revilay-revit-script-authoring/SKILL.md)** to author Revit 2026 Python code on the fly and pass it directly as an inline code string in `script`!

---

## 1. Authentication & ACC Project Admin Rule

- **100% Autodesk-Native SSO:** Callers sign in with their Autodesk Account (`revilay login` or automatic browser prompt on first MCP tool call). No local `APS_CLIENT_ID` or `APS_CLIENT_SECRET` is needed — only `REVILAY_BASE_URL`.
- **Single Authorization Rule (Project Admins Only):**
  - Both `run_revit_script` and all webhook management tools require the caller to be an **active Project Administrator** (`accessLevels.projectAdmin == true`) on that specific ACC project.
  - If a Hub/Account Admin receives `403 Forbidden`, remind them to join the target project in ACC first (ACC automatically makes Hub Admins Project Administrators once they join a project).

---

## 2. Important Consideration When Attaching a GitHub URL to a Webhook (`pin_commit`)

Whenever registering a webhook (`add_revit_sync_webhook`, `add_revit_publish_webhook`, `add_file_version_webhook`) where `script` is a **GitHub repository or branch URL**, inform the user of the two update modes and set `pin_commit` according to their preference:

1. **`pin_commit=False` (`auto_latest`, default):**
   - **Pros:** Single source of truth — whenever a tested bugfix or improvement is pushed to the repository, all subscribed projects automatically run the latest version with zero manual webhook updates.
   - **Cons:** If an external repo owner (or an unverified commit to `main`) introduces faulty or malicious code, that code runs automatically on the next Revit sync/publish.
2. **`pin_commit=True` (`pinned_commit`):**
   - **Pros:** Resolves and locks the exact 40-character Git commit SHA at registration time — immune to future upstream branch changes (recommended for external/third-party repositories or frozen project phases).
   - **Cons:** Updating to a newer version of the script requires re-running webhook registration to advance the pinned SHA.

---

## 3. MCP Tools & CLI Reference

### Option A: `revilay` MCP Server Tools (Preferred if connected)
- `run_revit_script(script, model, extra_files=None, dependencies=None, sync_with_central=False, download_result=True, output_path=None, cli_args=None, force_cache=False)`
- `list_webhooks(region=None)` *(returns webhooks for projects where the caller is Project Admin)*
- `add_revit_sync_webhook(model_url, script, pin_commit=False, sync_with_central=False, download_result=False, extra_files=None, dependencies=None, only_on_complete=True)`
- `add_revit_publish_webhook(model_url, script, pin_commit=False, sync_with_central=True, download_result=False, extra_files=None, dependencies=None, only_on_complete=True)`
- `add_file_version_webhook(folder_or_file_url, script, pin_commit=False, file_extension=None, specific_file_only=False, model=None, use_triggered_file_as="extra_file", sync_with_central=False, download_result=False, extra_files=None, dependencies=None)`
- `remove_webhook(hook_id, region=None)`
- `remove_all_webhooks(folder_or_file_url=None, event=None, region=None)`
- `check_auth_status()`

### Option B: CLI (`revilay`)
```bash
# Sign in with Autodesk & check status
revilay login
revilay whoami

# Run a script on an ACC Cloud Model
revilay run -s my_script.py -m "https://acc.autodesk.eu/docs/files/projects/..." --sync
```
