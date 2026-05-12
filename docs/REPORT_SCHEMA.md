# Report Schema Notes

Reports use the schema label `binaryninja_c2_exfil_static_report_v1`.

## Per-Sample Report

Important top-level fields include:

| Field | Description |
| --- | --- |
| `schema` | Report schema identifier. |
| `app` | Application name. |
| `path`, `file_name` | Source sample path and basename. |
| `generated_at` | Local timestamp for report generation. |
| `static_only` | Always true for intended operation. |
| `executed_sample` | Always false for intended operation. |
| `status` | Analysis status such as `ok`, `byte_scan_only`, or worker-failure fallback status. |
| `analysis_mode` | Binary Ninja headless or byte-fallback mode label. |
| `md5`, `sha1`, `sha256` | Sample hashes. |
| `sections` | Parsed PE section metadata and entropy where available. |
| `imports` | Binary Ninja import/symbol names when available. |
| `strings_sample` | Truncated string evidence sample. |
| `network_indicators` | Normalized URL, domain, IP, HTTP, DNS, transport, and API evidence. |
| `c2_network_communications` | Derived C2 communication findings. |
| `c2_data_exfiltration` | Derived exfiltration findings. |
| `scores` | C2, exfiltration, and overall scores from 0 to 100. |
| `summary` | Human-readable summary. |
| `errors`, `stage_errors` | Recoverable and stage-specific errors. |

## Network Indicators

The `network_indicators` object groups observations by type:

- `urls`
- `domains`
- `ips`
- `ports`
- `user_agents`
- `uri_paths`
- `http_methods`
- `http_headers`
- `dns_markers`
- `network_api_refs`
- `transport_markers`
- `all`

Each indicator row includes `type`, `indicator`, `risk`, `confidence`, `context`, `explanation`, optional `xrefs`, and optional `details`.

## Finding Rows

Findings include category, title, severity, confidence, detector name, evidence strings, explanation, optional function context, and structured details. Severity and confidence are heuristic triage aids, not proof of malicious activity.

## Aggregate Report

Aggregate reports use the schema label `binaryninja_c2_exfil_static_report_v1_aggregate` and contain batch counts, maximum scores, supported scope, and slimmed per-sample reports.
