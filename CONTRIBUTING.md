# Contributing

Thanks for helping improve the Binary Ninja C2 and Exfiltration Static Analyzer.

## Development Notes

- Keep analysis static-only. Do not add behavior that executes submitted binaries.
- Keep the finding scope limited to C2 network communications and C2 data exfiltration unless the project scope is explicitly changed.
- Preserve byte fallback behavior so the tool remains useful when Binary Ninja is not available.
- Keep generated reports, logs, and malware/sample files out of commits.

## Local Checks

Run a syntax check before submitting changes:

```powershell
python -m py_compile .\c2_exfil_binaryninja_static_analyzer.py
```

If you have PyQt6 and Binary Ninja configured, also launch the GUI and complete a small static test run:

```powershell
python .\c2_exfil_binaryninja_static_analyzer.py
```

## Pull Requests

Please include:

- A concise summary of the change.
- Any analysis-scope or report-schema impact.
- Screenshots when GUI behavior changes.
- Notes about Binary Ninja availability during testing.
