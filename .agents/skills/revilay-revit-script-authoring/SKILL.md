---
name: revilay-revit-script-authoring
description: >-
  Use this skill whenever you need to write, adapt, or debug a Python script on the fly to run
  inside Autodesk Revit 2026 via `revilay` (`revit-da-runner` / OmniScript) or attach to an ACC
  webhook (`run_revit_script`, `add_revit_sync_webhook`, `add_revit_publish_webhook`,
  `add_file_version_webhook`).
---

# Authoring On-the-Fly Revit 2026 Python Scripts for `revilay`

`revilay` delegates execution to `revire` (`revit-da-runner`), which embeds CPython 3.12 (`Python.Runtime` / Python.NET) directly inside **Autodesk Revit 2026** (`Autodesk.Revit+2026` on Windows x64).

Both direct runs (`POST /api/run` / `run_revit_script`) and webhook registrations (`POST /api/webhooks`) accept **raw inline Python code strings**, local `.py` files, or GitHub file/repository URLs.

---

## 1. Pre-Injected Built-In Globals

| Variable | Type | Description |
| :--- | :--- | :--- |
| `doc` | `Autodesk.Revit.DB.Document` | The active opened Revit document (local `input.rvt` or opened ACC Cloud Model). |
| `app` | `Autodesk.Revit.ApplicationServices.Application` | The headless Revit `Application` object. |
| `__revit__` | `Autodesk.Revit.ApplicationServices.Application` | Alias for `app`. |
| `files` | `dict[str, str]` | Maps each extra file's name (e.g. `"Building.ifc"`) to its local path in the DA working directory. |

---

## 2. Critical Rules for Every Revit 2026 Python Script

1. **Import `Autodesk.Revit.DB` directly:** `clr.AddReference("RevitAPI")` is already loaded at startup.
2. **Always commit `Transaction(doc, "...")`:** Wrap model edits in `t = Transaction(doc, "...")`, `t.Start()`, ..., `t.Commit()`. Never leave an open transaction at script exit.
3. **Returning structured output (`print` & `result`):**
   - `print(...)` is captured in `response["stdout"]`.
   - Assigning a JSON-serializable value to top-level `result = {...}` populates `response["result"]`. Convert `ElementId` to `el.Id.Value` (`int`) first.
4. **Revit 2026 API & Units:**
   - Use 64-bit `element.Id.Value` (not `.IntegerValue`, which was removed in Revit 2026).
   - Internal length unit is **decimal feet** (`1 ft = 304.8 mm = 0.3048 m`).
   - Prefer language-independent `BuiltInCategory` and `BuiltInParameter` enums over localized strings.
   - Pass third-party pip packages via `dependencies=["pandas", "openpyxl"]` (`win_amd64` Python 3.12 wheels are automatically cached in APS OSS).
