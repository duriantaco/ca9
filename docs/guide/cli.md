---
title: CLI Reference
description: Complete ca9 CLI reference for Python CVE reachability analysis, package inventory, supply-chain vetting, OSV scanning, SARIF, OpenVEX, SBOM enrichment, and AI capability checks.
---

# CLI Reference

ca9 provides reachability-aware CVE triage and local package security checks. The core
commands are `check` for existing SCA reports, `scan` for direct OSV.dev scanning,
`inventory` for normalized package evidence, `review` for npm dependency updates,
`vet` for supply-chain risk checks, `feed`
for local package-intelligence snapshots, `run` for supported npm/pip install
preflight, and `ingest-sarif` for normalizing static-analysis evidence from other tools.

## Global options

```bash
ca9 --version
ca9 --help
```

You can omit the `check` command when passing a report path:

```bash
ca9 snyk-report.json --repo .
```

## `ca9 check`

Analyze an existing SCA report for reachability.

```bash
ca9 check SCA_REPORT [OPTIONS]
```

Supported input reports are auto-detected:

- Snyk JSON
- Dependabot alerts JSON
- Trivy JSON
- Grype JSON
- OSV-Scanner JSON
- pip-audit JSON

Common options:

| Option | Description |
|---|---|
| `-r, --repo PATH` | Project repository path. Defaults to `.`. |
| `-c, --coverage PATH` | `coverage.py` JSON file for dynamic reachability evidence. |
| `-f, --format FORMAT` | `table`, `json`, `sarif`, `vex`, `remediation`, `action-plan`, `markdown`, or `html`. |
| `-o, --output PATH` | Write output to a file. |
| `-v, --verbose` | Show reasoning trace in table output. |
| `--auto-coverage` | Discover existing coverage data or generate it by running pytest. Off by default; ca9 never runs repository tests unless asked. |
| `--no-auto-coverage` | Accepted for compatibility; this is the default behavior. |
| `--show-confidence` | Show confidence scores in table output. |
| `--show-evidence-source` | Show affected component extraction source in table output. |
| `--proof-standard strict\|balanced` | Controls how aggressively ca9 allows suppressions. Defaults to `strict`. |
| `--capabilities` | Attach AI capability blast radius to reachable CVEs. |
| `--runtime-context PATH` | Apply deployment-aware context such as auth and network isolation. |
| `--trace-paths` | Trace exploit paths from entry points to vulnerable call sites. |
| `--threat-intel` | Enrich CVEs with EPSS and CISA KEV data. |
| `--otel-traces PATH` | Add production runtime evidence from an OTLP JSON export. |
| `--accepted-risks PATH` | TOML or JSON file listing findings that should not affect gates. |
| `--baseline PATH` | Previous ca9 JSON report for baseline comparison. |
| `--new-only` | Gate on new findings and findings that have become reachable since `--baseline`. |

Examples:

```bash
ca9 check snyk-report.json --repo .
ca9 check dependabot.json --repo . --coverage coverage.json --show-confidence
ca9 check trivy.json --repo . -f sarif -o ca9.sarif
ca9 check pip-audit.json --repo . -f vex -o openvex.json
ca9 check snyk-report.json --repo . --capabilities --trace-paths --threat-intel
ca9 check snyk-report.json --repo . --accepted-risks accepted-risks.toml
ca9 check snyk-report.json --repo . --baseline previous-ca9.json --new-only
```

## `ca9 scan`

Scan exact repository dependency versions directly through OSV.dev.

```bash
ca9 scan [OPTIONS]
```

`scan` resolves dependency inventory from the target repository. Dependencies without
exact versions are skipped by default so CI scans do not accidentally analyze the
ambient Python environment. Use `--allow-env-fallback` only when you intentionally
want to scan installed package versions for unresolved dependencies.

Additional scan options:

| Option | Description |
|---|---|
| `--offline` | Use cached OSV vulnerability details only. |
| `--refresh-cache` | Clear the OSV cache before fetching. |
| `--allow-env-fallback` | Use installed package versions when repo versions cannot be resolved. |
| `--max-osv-workers N` | Maximum concurrent OSV detail fetches. Defaults to `8`. |

Examples:

```bash
ca9 scan --repo .
ca9 scan --repo . --coverage coverage.json -f json
ca9 scan --repo . --offline --show-confidence
```

## `ca9 inventory`

Show normalized package inventory.

```bash
ca9 inventory [PATH] [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `-r, --repo PATH` | Project repository path. Defaults to `.`. |
| `-f, --format table\|json` | Output format. Defaults to `table`. |
| `-o, --output PATH` | Write output to a file. |

`inventory` reads `fyn.lock`, npm `package-lock.json`, and pnpm `pnpm-lock.yaml` v9.
It otherwise falls back to ca9's native Python manifest readers.

Examples:

```bash
ca9 inventory --repo .
ca9 inventory --repo . -f json -o ca9-inventory.json
```

## `ca9 protect`

Report whether the repository's dependency-install workflows are protected.
The command is local and read-only.

```bash
ca9 protect [PATH] [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `-r, --repo PATH` | Project repository path. Defaults to `.`. |
| `-f, --format table\|json\|markdown\|sarif` | Output format. Defaults to `table`. |
| `-o, --output PATH` | Write output to a file. |
| `--policy PATH` | ca9 package policy TOML. |
| `--scan-workflows / --no-scan-workflows` | Include local GitHub Actions trust-boundary checks. Enabled by default. |

`protect` detects npm, pip, uv, Poetry, Pipenv, PDM, pnpm, Yarn, fyn, and
PEP 751 lock workflows. It validates the npm v2/v3 and local pip requirements
workflows that `ca9 run` can currently enforce, reports other managers without
pretending to mediate them, and combines feed state, exception hygiene,
inventory, package-policy findings, and workflow decisions in
`ca9.protect.v1`. Blocking posture or policy decisions exit `1`; warnings exit
`0`.

Examples:

```bash
ca9 protect --repo .
ca9 protect --repo . -f json -o ca9-protect.json
ca9 protect --repo . -f sarif -o ca9-protect.sarif
ca9 protect --repo . --no-scan-workflows
```

## `ca9 review`

Compare npm v2/v3 lockfiles and hash-verified release artifacts without executing
package code.

```bash
ca9 review --base FILE --head FILE [OPTIONS]
```

| Option | Description |
|---|---|
| `--base FILE` | Required base `package-lock.json` file. |
| `--head FILE` | Required updated `package-lock.json` file. |
| `-f, --format json\|markdown` | Output format. Defaults to `markdown`. |
| `-o, --output PATH` | Write the report to a file. |
| `--cache-dir PATH` | Artifact cache directory. |
| `--trusted-registry HTTPS_ORIGIN` | Add an explicitly trusted artifact origin; repeatable. The npm registry remains trusted. |
| `--no-scan-artifacts` | Compare lock metadata without artifact downloads; changed behavior remains incomplete. |

The report keeps installed occurrences and dependency chains, compares lifecycle
and entry-point declarations and supported static observations, and marks gaps
explicitly. Exits `0` for a complete pass, `1` for a complete review or any block,
and `2` for incomplete evidence or invalid input. This is a bounded update review,
not a package-safety or behavioral-equivalence verdict. See
[Dependency Update Review](dependency-review.md) for examples and scope.

## `ca9 vet`

Run package supply-chain risk checks.

```bash
ca9 vet [PATH] [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `-r, --repo PATH` | Project repository path. Defaults to `.`. |
| `-f, --format table\|json` | Output format. Defaults to `table`. |
| `-o, --output PATH` | Write output to a file. |
| `--policy PATH` | ca9 package policy TOML. |
| `--trusted-index URL` | Trusted package index. Can be repeated. Defaults to PyPI and npmjs. |
| `--private-index URL` | Private package index allowed for internal package names. Can be repeated. |
| `--internal-package PATTERN` | Internal package name or glob pattern, e.g. `acme-*`. Can be repeated. |
| `--malware-query` | Query OSV for known malicious-package advisories. |
| `--scan-publisher-changes` | Query public npm metadata for recent publisher changes after release dormancy in direct, locked dependencies. |
| `--scan-artifacts` | Hash-verify, unpack, and statically inspect package artifacts. |
| `--pnpm-registry URL` | Select a trusted HTTPS registry for pnpm pins that have an integrity hash and omit the tarball URL. |
| `--max-pnpm-resolutions N` | Maximum unique pnpm pins to look up from the selected registry. Defaults to `100`. |
| `--scan-workflows` | Scan GitHub Actions workflows for risky token, OIDC, and trust-boundary patterns. |
| `--allow-unhashed-downloads` | Allow artifact scanning when the lockfile has no artifact hash. |
| `--max-artifact-mb N` | Maximum artifact download size for `--scan-artifacts`. Defaults to `100`. |
| `--max-artifact-entries N` | Maximum entries to unpack per artifact, including directories. Accepts `1` to `20000` and defaults to `5000`. |
| `--local-artifact-root DIR` | Extra directory whose local lockfile artifacts `--scan-artifacts` may read. Artifacts inside `--repo` are always readable. Can be repeated. |
| `--deny-license ID` | Denied license identifier. Can be repeated. |
| `--require-known-license` | Warn when scanned artifact metadata has no known license. |
| `--offline` | Use cached OSV data and skip pnpm registry lookups. Publisher scans require network access. |
| `--refresh-cache` | Clear OSV cache before `--malware-query`. |
| `--max-osv-workers N` | Maximum concurrent OSV detail fetches. Defaults to `8`. |

Examples:

```bash
ca9 vet --repo .
ca9 vet --repo . --scan-artifacts
ca9 vet --repo . --scan-artifacts --pnpm-registry https://registry.npmjs.org
ca9 vet --repo . --scan-publisher-changes
ca9 vet --repo . --scan-workflows
ca9 vet --repo . --malware-query --offline
ca9 vet --repo . --internal-package 'acme-*' --private-index https://packages.acme.internal/simple
ca9 vet --repo . --deny-license AGPL-3.0 --deny-license GPL-3.0
```

`vet` uses an installed `ca9.feed.v1` feed for local malware and package-age decisions
when policy enables those checks; release times the feed lacks come from registry
metadata, or only from the local release-time cache with `--offline`. `--malware-query` is an additional OSV query path, not
the feed path. See [Supply-Chain Vetting](supply-chain.md) for details on current
findings and limits.

Use `--pnpm-registry` for pins served by the selected registry. A custom registry
also needs approval through `--trusted-index` or the package policy. Mark internal
package patterns with `--internal-package` to exclude them from these lookups.
ca9 verifies the upstream archive against the lockfile hash. The JSON report
records the number of unique pins scanned and skipped under `artifact_coverage.pnpm`.

If an artifact exceeds the entry limit, retry with a higher bounded value such as
`--max-artifact-entries 10000`. ca9 still verifies pinned hashes and enforces the
archive path, link, decompression, and extracted-size checks.

## `ca9 policy`

Validate or explain the effective package policy.

```bash
ca9 policy validate [OPTIONS]
ca9 policy explain [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `--policy PATH` | ca9 package policy TOML. |
| `-f, --format table\|json` | Output format for `explain`. Defaults to `table`. |

Examples:

```bash
ca9 policy validate --policy ca9.toml
ca9 policy explain --policy ca9.toml
```

Top-level `[[exceptions]]` entries can downgrade a matching policy decision to
`warn` or `pass`. Each entry requires `policy_id`, `owner`, `reason`, and an ISO
`expires` date; optional `ecosystem`, `package`, and `version` selectors narrow
the scope. Applied entries are included in decision evidence, expired entries
do not match, and `ca9.malware` cannot be overridden.

## `ca9 feed`

Manage local package-intelligence feed snapshots.

```bash
ca9 feed update [OPTIONS]
ca9 feed status [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `--from PATH_OR_URL` | Feed bundle `https://` URL, JSON file, or directory containing `snapshot.json`. Optional for `update`. |
| `--allow-downgrade` | Install a snapshot older than the one already installed (otherwise refused as a possible rollback). |
| `--require-attestation` | Verify the downloaded bundle with `gh attestation verify --repo duriantaco/ca9 --cert-identity https://github.com/duriantaco/ca9/.github/workflows/feed.yml@refs/heads/main --source-ref refs/heads/main --deny-self-hosted-runners` before installing it. Fails, installing nothing, when `gh` is missing, verification fails, or the source is a snapshot directory. |
| `--policy PATH` | ca9 package policy TOML for `status` offline/stale behavior. |
| `-f, --format table\|json` | Output format. Defaults to `table`. |

`ca9 feed update` resolves the source in this order: `--from`, `CA9_FEED_URL`, then the
built-in default feed URL on the project's published `feed` branch. Use `--from` or
`CA9_FEED_URL` to select a local or alternate hosted bundle.

Feed bundles use schema `ca9.feed.v1` with `npm-malware`, `pypi-malware`,
`npm-releases`, and `pypi-releases`, plus the optional `npm-malware-ranges` and
`pypi-malware-ranges` datasets (bounded OSV malware ranges, matched with npm semver or
PEP 440 ordering; older clients ignore them) and the optional `npm-suspicious` and
`pypi-suspicious` datasets (new releases of popular packages flagged by the hourly
sentinel; see the supply-chain guide). The hosted feed is published every hour; its OSV
malware data is rebuilt every 6 hours, and `ca9 feed status` shows when as
`OSV data built`. ca9 stores snapshots under `~/.cache/ca9/feed/` and
verifies per-dataset SHA-256 hashes before use. `http://` sources are refused, downloads
are capped at 256 MiB, snapshots dated more than a day in the future are rejected, and a
snapshot is treated as stale no later than 30 days after it was built. A missing or stale
feed produces a warning on every `vet`, `protect`, `scripts audit`, and `run`; a stale
snapshot is still used for matching.

Examples:

```bash
ca9 feed update
ca9 feed update --require-attestation
ca9 feed update --from ./ca9-feed.json
ca9 feed status --policy ca9.toml -f json
```

## `ca9 run`

Preflight and run supported package-manager install commands.

```bash
ca9 run [OPTIONS] -- COMMAND
```

Supported command families:

- `npm ci` and its clean-install aliases
- `npm install <direct package spec>`
- `npm i <direct package spec>`
- `pip install <direct package spec>`
- `python -m pip install <direct package spec>`
- `pip install -r <local requirements file> [-c <local constraints file>]`

Options:

| Option | Description |
|---|---|
| `--policy PATH` | ca9 package policy TOML. |
| `--dry-run` | Run preflight only; do not execute the child command. |
| `--audit-log PATH` | Runtime audit JSONL path. Defaults to `~/.cache/ca9/audit.jsonl`. |
| `-f, --format table\|json` | Output format. Use `--dry-run` with JSON pass decisions. |

`run` checks registry policy, local feed malware, package-age policy, install scripts with
secret-bearing environment variables, and unsupported sources before executing the child
command. Unless a trusted policy sets `package_age.enabled = false` or
`package_age.minimum_hours = 0`, `run` holds versions published less than 24 hours ago
(release times from registry metadata) and names an older version to use instead. When a feed is available, npm and PyPI loopback gateways can hide denied
versions or links from the package manager and record those gateway decisions in the
runtime audit log.

For `npm ci` and its aliases, every exact non-project package in
`package-lock.json` is checked, including transitives. Missing, unreadable, or
unsupported lockfiles block before npm starts. Lockfile versions 2 and 3 are
supported; `npm-shrinkwrap.json` is not yet supported. Zero-argument `npm install` /
`npm i` is intentionally unsupported because npm may update an out-of-sync lockfile;
use `npm ci` when ca9 must prove the installed set matches the checked lock.

Requirement and constraint includes resolve relative to the containing file and
must stay inside the repository. ca9 supports nested local includes, hashes,
markers, index evidence, and constraints that refine declared requirements.
Remote requirement files, direct/editable/local dependencies, extra indexes,
find-links, include cycles, and escaping paths block before pip starts. When the
PyPI gateway is active, its loopback URL is appended as the final pip index
option so an index declared inside a requirements file cannot bypass mediation.

Examples:

```bash
ca9 run --dry-run -- npm ci
ca9 run --dry-run -- npm install express@4.18.2
ca9 run -- npm i @scope/pkg@1.2.3
ca9 run -- python -m pip install requests==2.31.0
ca9 run -- pip install requests==2.31.0
ca9 run -- pip install -r requirements.txt -c constraints.txt
```

## `ca9 ingest-sarif`

Normalize SARIF 2.1.0 scanner output into ca9 evidence findings.

```bash
ca9 ingest-sarif SARIF_INPUT [OPTIONS]
```

Options:

| Option | Description |
|---|---|
| `-r, --repo PATH` | Project repository path. Defaults to `.`. |
| `-f, --format table\|json` | Output format. Defaults to `table`. |
| `-o, --output PATH` | Write output to a file. |

Examples:

```bash
ca9 ingest-sarif codeql.sarif --repo . -f json -o ca9-evidence.json
ca9 ingest-sarif semgrep.sarif --repo . -f table
```

The JSON output uses `ca9.evidence.v1` and preserves tool, rule, location,
fingerprint, severity, and confidence metadata for agentic triage.

## Output formats

| Format | Use case |
|---|---|
| `table` | Human-readable terminal output. |
| `json` | Machine-readable report with evidence and summary fields. |
| `sarif` | GitHub code scanning and SARIF-compatible security tools. |
| `vex` | OpenVEX exploitability statements. |
| `markdown` | Human-readable report for PR comments or artifacts. |
| `html` | Standalone human-readable report artifact. |
| `remediation` | Prioritized remediation actions and compensating controls. |
| `action-plan` | CI/CD decision output for block, PR, revoke, or notify workflows. |

## Proof standards

| Standard | Behavior |
|---|---|
| `strict` | Downgrades weak suppressions to `INCONCLUSIVE` when dependency graph or coverage evidence is not strong enough. This is the default. |
| `balanced` | Preserves more `UNREACHABLE` verdicts when evidence points that way, even if coverage or graph quality is weaker. |

Use `strict` for CI gates and security reviews. Use `balanced` when exploring noise reduction locally.

## Accepted risks and baselines

Accepted risks are useful for temporary exceptions that should not fail CI while a fix is tracked elsewhere.
When these policy options are used, ca9 keeps ignored findings visible in `ignored_results` while excluding them from exit-code decisions.
Create baseline reports without `--accepted-risks` or `--new-only` when you need a full inventory snapshot.

```toml
[[risk]]
id = "CVE-2024-1234"
package = "requests"
version = "2.31.0"
reason = "Compensating control deployed while waiting for upstream fix"
expires = "2026-06-30"
owner = "security"
```

Apply the file:

```bash
ca9 check report.json --repo . --accepted-risks accepted-risks.toml
```

For baseline gating, first save a full JSON report:

```bash
ca9 check report.json --repo . -f json -o ca9-baseline.json
```

Then gate on new findings and findings that have become reachable.

```bash
ca9 check report.json --repo . --baseline ca9-baseline.json --new-only
```

## Other commands

### `ca9 capabilities`

Scan a repository for AI capabilities and emit an AI-BOM summary or JSON.

```bash
ca9 capabilities --repo .
ca9 capabilities --repo . -f json -o aibom.json
```

### `ca9 cap-diff`

Compare two AI-BOM documents and summarize added, removed, or widened capabilities.

```bash
ca9 cap-diff --base base-aibom.json --head head-aibom.json --md capability-diff.md
```

### `ca9 cap-gate`

Evaluate a capability diff against a policy file.

```bash
ca9 cap-gate --diff capability-diff.json --policy ca9-policy.yaml
```

### `ca9 vex-diff`

Compare two OpenVEX documents and fail when vulnerabilities become affected or newly require attention.

```bash
ca9 vex-diff --base previous.openvex.json --head current.openvex.json
```

### `ca9 action-plan`

Generate a machine-readable CI/CD action plan from an SCA report.

```bash
ca9 action-plan snyk-report.json --repo . --coverage coverage.json -o action-plan.json
```

### `ca9 trace`

Trace exploit paths from project entry points to vulnerable API call sites.

```bash
ca9 trace snyk-report.json --repo . --coverage coverage.json --vuln-id CVE-2024-1234
```

### `ca9 enrich-sbom`

Enrich a CycloneDX or SPDX SBOM with reachability verdicts.

```bash
ca9 enrich-sbom sbom.json --repo . --coverage coverage.json -o sbom.ca9.json
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No reachable CVEs were found, or the command completed without an action-blocking result. |
| `1` | Reachable CVEs, VEX regressions, or blocking supply-chain findings require attention. |
| `2` | Reachability is inconclusive, dependency scan coverage is partial, or a capability/action policy produced a blocking decision. |

Input errors such as invalid JSON, missing files, or unsupported formats also return a non-zero exit code with a Click error message.

`ca9 review` uses its own comparison decisions: `0` for a complete pass, `1` for
a complete review or any block, and `2` for incomplete evidence or invalid input.
