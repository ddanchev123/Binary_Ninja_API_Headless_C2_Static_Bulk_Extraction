# Security Policy

## Purpose

This project is intended for defensive malware triage and static reverse-engineering workflows. It should not execute analyzed samples.

## Handling Samples

- Do not commit malware, suspicious binaries, proprietary samples, or customer data.
- Keep samples in ignored local folders such as `samples/`, `malware/`, or `quarantine/`.
- Treat generated reports as potentially sensitive because they can contain paths, hashes, indicators, strings, and infrastructure references.

## Reporting Security Issues

If you find a security issue in the analyzer, open a private advisory or contact the project maintainer through the repository's preferred private channel. Include reproduction steps, affected version/commit, and whether the issue can cause sample execution, data exposure, or incorrect triage output.

## Supported Scope

The current analyzer scope is static C2/exfiltration triage. Findings outside that scope may be useful, but they should not be reported as supported behavior unless the project scope changes.
