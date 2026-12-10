---
title: Supported Formats
description: Input and output formats supported by ca9 for Python CVE reachability analysis, including Snyk, Dependabot, Trivy, Grype, OSV-Scanner, pip-audit, SARIF, OpenVEX, CycloneDX, and SPDX.
---

# Supported Formats

ca9 supports two kinds of input:

- Existing SCA reports from tools such as Snyk, Dependabot, Trivy, Grype,
  OSV-Scanner, and pip-audit.
- Repository or environment dependency inventory scanned directly against OSV.dev with `ca9 scan`.
- Package inventory from manifests, `fyn.lock`, npm `package-lock.json`, and pnpm `pnpm-lock.yaml` v9 with `ca9 inventory` and `ca9 vet`.

It can also emit multiple output formats for humans, CI systems, code scanning, VEX workflows, and SBOM enrichment.

## Input: SCA reports

### Snyk

Generate a Snyk report:

```bash
snyk test --json > snyk-report.json
ca9 check snyk-report.json --repo .
```

Supported layouts:

- Single-project JSON with a `vulnerabilities` array.
- Multi-project JSON with an array of project objects, each containing `vulnerabilities`.

### Dependabot

Export Dependabot alerts with the GitHub CLI:

```bash
gh api repos/{owner}/{repo}/dependabot/alerts > dependabot.json
ca9 check dependabot.json --repo .
```

ca9 extracts advisory IDs, aliases, CWE IDs, package names, vulnerable ranges, severities, titles, source URLs, timestamps, and dependency relationship data where present.

### Trivy

Generate a Trivy JSON report:

```bash
trivy fs --format json --output trivy.json .
ca9 check trivy.json --repo .
```

ca9 reads package vulnerability findings from Trivy result entries and preserves dependency metadata when the report contains it.

### Grype

Generate native Grype JSON, then use ca9 as a conservative Python reachability layer:

```bash
grype dir:. --output json > grype.json
ca9 check grype.json --repo .
```

ca9 reads Grype's `matches` entries, preserving the matched package identity,
ecosystem, severity, aliases, references, and advisory source. Python/PyPI matches
enter ca9 reachability analysis. Matches from other ecosystems are retained but
reported as `INCONCLUSIVE`; ca9 does not apply Python import evidence to them.

### OSV-Scanner

Analyze OSV-Scanner's native JSON output without querying OSV again:

```bash
osv-scanner scan --format json . > osv-scanner.json
ca9 check osv-scanner.json --repo .
```

ca9 reads the official `results[].packages[]` layout and preserves key OSV
advisory metadata, including aliases, affected ranges, references, timestamps,
and severity. This path is useful when OSV-Scanner already owns dependency
discovery or when its report must be retained as the source artifact.

### pip-audit

Generate a pip-audit JSON report:

```bash
pip-audit --format json --output pip-audit.json
ca9 check pip-audit.json --repo .
```

ca9 maps pip-audit vulnerability entries into its common `Vulnerability` model for reachability analysis.
pip-audit aliases are preserved so PYSEC findings can still match CVE-oriented reachability rules.

## Input: Direct OSV scanning

`ca9 scan` queries OSV.dev without requiring a separate SCA tool:

```bash
ca9 scan --repo .
```

The scanner prefers exact dependency versions from the repository. Dependencies without
resolved versions are skipped by default; pass `--allow-env-fallback` only when you
intentionally want ca9 to use versions from the current Python environment.
OSV vulnerability details populate advisory aliases, CWE/CPE IDs, source URLs, published/modified timestamps, and cache freshness metadata in JSON, SARIF, and OpenVEX outputs.

Useful scan options:

```bash
ca9 scan --repo . --offline
ca9 scan --repo . --refresh-cache
ca9 scan --repo . --max-osv-workers 16
```

## Input: Package inventory and lockfiles

`ca9 inventory` and `ca9 vet` read `fyn.lock`, npm `package-lock.json`, and pnpm
`pnpm-lock.yaml` v9. They extract resolved packages, dependency edges, and artifact
evidence recorded in the lockfile. pnpm inventory includes workspace links, peer
dependency variants, and the separate package-manager document when present.
When pnpm records an integrity pin without a tarball URL, ca9 retains the pin.
Use `ca9 vet --scan-artifacts --pnpm-registry URL` to locate the upstream archive
at the selected registry and verify it against that pin.

```bash
ca9 inventory --repo . -f json
ca9 vet --repo . -f json
```

Without lockfiles, ca9 falls back to native Python manifest readers.

## Output formats

### Table

Default human-readable terminal output:

```bash
ca9 check snyk-report.json --repo .
```

Add more evidence columns with:

```bash
ca9 check snyk-report.json --repo . --show-confidence --show-evidence-source
```

### JSON

Machine-readable report with summary, verdicts, evidence, warnings, confidence scores, optional enrichment data, and `ignored_results` for accepted-risk or baseline findings that did not affect the gate:

```bash
ca9 check snyk-report.json --repo . -f json -o ca9-report.json
```

`ca9 inventory -f json` emits `ca9.inventory.v1`. `ca9 vet -f json` emits
`ca9.vet.v1`, including inventory summary, supply-chain findings, policy decisions,
warnings, and artifact scan counts.

Each result also includes an `advisory` object with normalized identity metadata:

```json
{
  "ecosystem": "pypi",
  "aliases": ["CVE-2024-12345"],
  "cwes": ["CWE-79"],
  "cpes": [],
  "source": "osv.dev",
  "url": "https://osv.dev/vulnerability/GHSA-...",
  "published_at": "2024-01-01T00:00:00Z",
  "modified_at": "2024-01-02T00:00:00Z",
  "fetched_at": "2024-01-03T00:00:00Z",
  "cache_stale": false
}
```

### SARIF

Use SARIF for GitHub code scanning or SARIF-compatible security tools. Accepted-risk and baseline findings are emitted as suppressed SARIF results so audit tools can still see them:

```bash
ca9 check snyk-report.json --repo . -f sarif -o ca9.sarif
```

### OpenVEX

Generate OpenVEX exploitability statements. Policy-ignored findings remain in the VEX document with `ca9.policy_ignored` metadata:

```bash
ca9 check snyk-report.json --repo . -f vex -o openvex.json
```

Compare VEX documents over time:

```bash
ca9 vex-diff --base previous.openvex.json --head current.openvex.json
```

### Markdown and HTML

Generate human-readable reports for pull request comments, build artifacts, or internal review:

```bash
ca9 check snyk-report.json --repo . -f markdown -o ca9-report.md
ca9 check snyk-report.json --repo . -f html -o ca9-report.html
```

### Remediation plan

Generate prioritized remediation actions:

```bash
ca9 check snyk-report.json --repo . -f remediation -o remediation.json
```

For a reachable finding, ca9 selects the lowest reported patch newer than the
installed version that falls outside the advisory's affected ranges. If the
report gives only a version range for the installed package, ca9 keeps the
scanner's patch candidates available for review.

### Action plan

Generate a CI/CD decision object:

```bash
ca9 check snyk-report.json --repo . -f action-plan -o action-plan.json
ca9 action-plan snyk-report.json --repo . -o action-plan.json
```

Upgrade actions list the reachable advisory IDs for each package and installed
version. If their reported fixes establish a common target, the plan recommends
one upgrade. Otherwise a review action lists the individual fixes. Project
dependency constraints still need to be checked when applying the upgrade.

### SBOM enrichment

Enrich CycloneDX or SPDX JSON with ca9 reachability verdicts:

```bash
ca9 enrich-sbom sbom.json --repo . --coverage coverage.json -o sbom.ca9.json
```

### AI-BOM capability output

Scan for AI assets and capabilities:

```bash
ca9 capabilities --repo . -f json -o aibom.json
```

Diff and gate capability changes:

```bash
ca9 cap-diff --base base-aibom.json --head head-aibom.json --md cap-diff.md
ca9 cap-gate --diff cap-diff.json --policy ca9-policy.yaml
```

## Adding a new parser

ca9 uses a protocol-based parser architecture. To add support for another SCA tool:

1. Create a new file in `src/ca9/parsers/`.
2. Implement the `SCAParser` protocol.
3. Register the parser class in `src/ca9/parsers/__init__.py`.

```python
from typing import Any

from ca9.models import Vulnerability


class MyToolParser:
    def can_parse(self, data: Any) -> bool:
        return isinstance(data, dict) and "my_tool_version" in data

    def parse(self, data: Any) -> list[Vulnerability]:
        return [
            Vulnerability(
                id=item["id"],
                package_name=item["package"],
                package_version=item["version"],
                severity=item.get("severity", "unknown"),
                title=item.get("title", ""),
                description=item.get("description", ""),
            )
            for item in data["findings"]
        ]
```
