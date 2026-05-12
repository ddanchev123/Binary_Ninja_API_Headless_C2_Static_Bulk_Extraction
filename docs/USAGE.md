# Usage Guide

## Start the Application

```powershell
python .\c2_exfil_binaryninja_static_analyzer.py
```

The current entry point starts the PyQt6 GUI. Command-line analysis arguments are intentionally ignored by the script.

## Configure Inputs

- `Add Files` queues individual binaries.
- `Add Folder` queues a directory.
- `Recursive folder ingest` is enabled by default.
- The default extension list is `.exe,.dll,.sys,.scr,.ocx,.bin,.so,.dylib`.
- Use `*` as the extension value to scan all files.

## Configure Analysis

| Setting | Default | Notes |
| --- | --- | --- |
| Output folder | `c2_exfil_binaryninja_reports` | Holds JSON, CSV, and HTML reports. |
| Max file MiB | `512` | Raw byte reads are capped for safety and responsiveness. |
| Max strings | `7000` | Applies to raw and Binary Ninja string collection. |
| Max functions | `400` | Limits function evidence extraction. |
| Min string length | `5` | Minimum printable string length. |
| Byte fallback | Enabled | Keeps reporting available without Binary Ninja. |
| Deep IL call operand extraction | Disabled | More expensive optional evidence pass. |

## Review Results

The GUI exposes four tabs:

- `Samples`: one row per analyzed sample with status, scores, Binary Ninja usage, hash, and report path.
- `Findings`: derived C2 and exfiltration findings with severity, confidence, detector, and function context.
- `Network Evidence`: URLs, domains, IPs, HTTP markers, API indicators, DNS markers, transport markers, and xrefs.
- `Log`: runtime progress and diagnostic messages.

## Output Review

Use the toolbar to open the output folder or generated dashboard after a run completes. The HTML dashboard is designed for quick triage sharing, while JSON reports preserve deeper evidence for automation.
