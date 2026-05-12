# Binary Ninja C2 and Exfiltration Static Analyzer

Static-only defensive triage for binaries with a focused scope: C2 network communications and C2 data exfiltration. The tool uses Binary Ninja's headless Python API when available, falls back to byte/string analysis when it is not, and writes per-sample JSON plus aggregate CSV/HTML reporting.

![Application main window](docs/assets/screenshots/application-main-window.png)

## What It Does

- Scans executable samples without running them.
- Uses Binary Ninja BinaryView data, functions, imports, strings, xrefs, and IL text when the API is available.
- Falls back to raw-byte, PE-section, printable-string, and decoded-string evidence if Binary Ninja cannot be imported or used.
- Reports only two finding categories:
  - `c2_network_communications`
  - `c2_data_exfiltration`
- Produces per-sample JSON reports, aggregate JSON, CSV summaries, and an HTML dashboard.

## Technical Flow

![Analyzer pipeline](docs/assets/diagrams/analyzer-pipeline.svg)

![Evidence model](docs/assets/diagrams/evidence-to-findings.svg)

![Output artifacts](docs/assets/diagrams/output-artifacts.svg)

## Requirements

- Python 3.10 or newer.
- PyQt6 for the GUI.
- Binary Ninja installed locally for full headless static analysis.
- A Binary Ninja license/API setup that supports external Python/headless use.

Install Python dependencies:

```powershell
python -m pip install -r requirements.txt
```

Install the Binary Ninja Python API for the interpreter you will use:

```powershell
python "C:\Program Files\Vector35\BinaryNinja\scripts\install_api.py"
```

The analyzer also attempts to discover Binary Ninja from common Windows install paths and from these environment variables:

- `BINARYNINJA_INSTALL_DIR`
- `BN_INSTALL_DIR`
- `BINARY_NINJA_PATH`
- `BINARYNINJADIR`

## Usage

Start the GUI:

```powershell
python .\c2_exfil_binaryninja_static_analyzer.py
```

In the application:

1. Add one or more files or folders.
2. Confirm the output folder and file extensions.
3. Leave byte fallback enabled unless you want analysis to fail when Binary Ninja is unavailable.
4. Enable deep IL call operand extraction only when you need more expensive operand-level evidence.
5. Start static analysis and review the Samples, Findings, Network Evidence, and Log tabs.

## Default Inputs

The GUI filters recursively by default for:

```text
.exe, .dll, .sys, .scr, .ocx, .bin, .so, .dylib
```

Set the extension field to `*` in the GUI to allow every file type.

## Output Files

By default, output is written to `c2_exfil_binaryninja_reports` in the working directory.

| Artifact | Purpose |
| --- | --- |
| `*_c2_exfil_report.json` | Full per-sample static-analysis result. |
| `aggregate_*_c2_exfil.json` | Slim aggregate of all sample results. |
| `summary_*_c2_exfil.csv` | Spreadsheet-friendly summary. |
| `dashboard_*_c2_exfil.html` | Local HTML dashboard for triage review. |
| `c2_exfil_gui_logs/*.log` | GUI console and exception logs. |

## Repository Layout

```text
.
├── c2_exfil_binaryninja_static_analyzer.py
├── docs/
│   ├── ARCHITECTURE.md
│   ├── REPORT_SCHEMA.md
│   ├── SCREENSHOTS.md
│   ├── USAGE.md
│   └── assets/
│       ├── diagrams/
│       └── screenshots/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/
├── requirements.txt
├── CONTRIBUTING.md
├── SECURITY.md
└── CHANGELOG.md
```

## Safety Scope

This project is designed for defensive static analysis. It does not execute analyzed samples. It does not attempt ransomware, CWE, persistence, decryptor, or generic malware capability scoring; those broader categories are intentionally outside the current project scope.

## More Documentation

- [Usage guide](docs/USAGE.md)
- [Architecture details](docs/ARCHITECTURE.md)
- [Report schema notes](docs/REPORT_SCHEMA.md)
- [Screenshot catalog](docs/SCREENSHOTS.md)

## License

No public reuse license has been selected yet. Add a project-owner-approved `LICENSE` file before publishing if you want to grant explicit reuse rights.
