# Architecture

The analyzer is a single-file Python GUI application with isolated worker processes for per-sample analysis. The repository currently does not contain an `api/` module directory; all analyzer code is in `c2_exfil_binaryninja_static_analyzer.py`.

## Pipeline

![Analyzer pipeline](assets/diagrams/analyzer-pipeline.svg)

1. The GUI collects files and folders, filters by extension, and resolves unique input paths.
2. Each sample is analyzed in a spawned worker process so native Binary Ninja crashes are contained outside the GUI thread.
3. The worker computes hashes, PE section metadata, printable strings, decoded strings, and optional Binary Ninja evidence.
4. Evidence is normalized into network indicators, function evidence, IL call operands, and final findings.
5. The GUI writes per-sample and aggregate artifacts, then displays tables for triage review.

## Binary Ninja Path

When Binary Ninja is available, the analyzer uses:

- `BinaryView.update_analysis_and_wait()`
- `BinaryView.get_symbols()`
- `BinaryView.strings`
- `BinaryView.get_code_refs()`
- `BinaryView.functions`
- Function IL text from HLIL, MLIL, and LLIL where available
- Optional IL call operand extraction

The script bootstraps common Windows Binary Ninja install locations and honors Binary Ninja-related environment variables listed in the README.

## Fallback Path

When Binary Ninja is unavailable, blocked by license state, or fails inside an isolated worker, the analyzer can continue in byte-scan-only mode. This mode uses raw bytes, printable strings, UTF-16LE strings, decoded base64/zlib-looking strings, PE section metadata, and regex/network marker extraction.

## Evidence to Findings

![Evidence model](assets/diagrams/evidence-to-findings.svg)

The analyzer first gathers raw evidence, then derives scoped findings. It deliberately separates observable indicators from scored findings so analysts can review both the raw trail and the summarized conclusion.

## Output Model

![Output artifacts](assets/diagrams/output-artifacts.svg)

Report writers produce:

- Full per-sample JSON reports.
- Slim aggregate JSON for batch summaries.
- CSV rows for spreadsheets and SIEM-style ingest.
- A local HTML dashboard for analyst review.

## Guardrails

- Samples are never executed.
- The finding categories are limited to C2 communications and C2 data exfiltration.
- Wider malware capability categories are intentionally excluded.
- Generated reports may contain sensitive indicators and local paths.
