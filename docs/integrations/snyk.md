---
title: Snyk Reachability Analysis For Python
description: Add ca9 Python CVE reachability analysis to Snyk JSON reports with coverage evidence, SARIF output, and OpenVEX generation.
---

# Snyk

Use ca9 to add local Python reachability evidence and an explicit before/after triage funnel to Snyk JSON output — without uploading code or hiding ambiguous results behind black-box scores.

```bash
snyk test --json > snyk-report.json
ca9 check snyk-report.json --repo .
```

## Verify quietness on your own Snyk report

ca9 preserves the Snyk input source and prints a transparent funnel showing how many raw alerts are reachable (`Fix now`), provably unreachable (`Suppressed`), or held back (`Needs review`) alongside the exact evidence gaps explaining why ca9 refused to guess:

```text
Triage funnel (Snyk -> ca9 strict):
  Input alerts:   4
  Fix now:        1  (reachable)
  Suppressed:     0  (0% — provably unreachable)
  Needs review:   3  (inconclusive — refused to guess without proof)

Why ca9 did not suppress inconclusive findings:
  - 2x imported without coverage measurement (pass --coverage coverage.json)
  - 1x guessed import name (run inside project venv for installed package metadata)
```

## With test coverage

```bash
coverage run -m pytest
coverage json -o coverage.json
ca9 check snyk-report.json --repo . --coverage coverage.json --show-confidence
```

## CI artifacts

```bash
ca9 check snyk-report.json --repo . -f sarif -o ca9.sarif
ca9 check snyk-report.json --repo . -f vex -o openvex.json
ca9 check snyk-report.json --repo . -f remediation -o remediation.json
```

For release gates, prefer `--proof-standard strict`.
