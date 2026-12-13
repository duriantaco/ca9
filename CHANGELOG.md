# Changelog

All notable changes to ca9 will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.0](https://github.com/duriantaco/ca9/compare/v0.9.0...v0.10.0) (2026-12-13)


### Features

* **api:** check if a package is new ([52a69eb](https://github.com/duriantaco/ca9/commit/52a69eb8a69ab50b541997f3ca24d9c916733870))
* improve reachability, slopsquatting, and obfuscated exfil accuracy ([#57](https://github.com/duriantaco/ca9/issues/57)) ([b17bd78](https://github.com/duriantaco/ca9/commit/b17bd7882d30afa2244ba8850c5b065f2b636828))
* **review:** show dependency behavior changes in pull requests ([#52](https://github.com/duriantaco/ca9/issues/52)) ([3977bd8](https://github.com/duriantaco/ca9/commit/3977bd8193fb41d4b239b855e508f75995e499bd))
* **sentinel:** add real-time firehose alerts, guard auto-refresh, and backend sandbox ([#58](https://github.com/duriantaco/ca9/issues/58)) ([57a0aa7](https://github.com/duriantaco/ca9/commit/57a0aa74e96a843b15267a095da48389dfe1c712))
* **supply-chain:** add local PR checks and expand package scanning ([#55](https://github.com/duriantaco/ca9/issues/55)) ([528adea](https://github.com/duriantaco/ca9/commit/528adeab4305adfa013c1a488be3fba0a32b80d2))


### Bug Fixes

* **scan:** report incomplete checks and preserve actionable triage results ([#51](https://github.com/duriantaco/ca9/issues/51)) ([ad2c629](https://github.com/duriantaco/ca9/commit/ad2c62903a3907979a0f3b1268d9e346b15c3515))
* **triage:** correct Python dependency selection and reachability verdicts ([#53](https://github.com/duriantaco/ca9/issues/53)) ([8638fbc](https://github.com/duriantaco/ca9/commit/8638fbc7dfc8a1ed0be7180636e0f762f3391a5b))

## [0.9.0](https://github.com/duriantaco/ca9/compare/v0.8.0...v0.9.0) (2026-11-10)


### Features

* **threat-intel:** add bounded dated EPSS and KEV observations ([#47](https://github.com/duriantaco/ca9/issues/47)) ([7b388e4](https://github.com/duriantaco/ca9/commit/7b388e479694e53210096eaa79eacae5c460ff29))

## [0.8.0](https://github.com/duriantaco/ca9/compare/v0.7.1...v0.8.0) (2026-11-09)


### Features

* supply-chain v4 detection and early-warning sentinel ([#45](https://github.com/duriantaco/ca9/issues/45)) ([479708f](https://github.com/duriantaco/ca9/commit/479708ff27b92eeeb0bc4bfa04c3a2d0c2c27c2a))

## [0.7.1](https://github.com/duriantaco/ca9/compare/v0.7.0...v0.7.1) (2026-11-08)


### Bug Fixes

* **engine:** let a located vulnerable call outweigh the submodule guess ([#43](https://github.com/duriantaco/ca9/issues/43)) ([091960f](https://github.com/duriantaco/ca9/commit/091960f875f8ab518584a76fccb35952070057fe))

## [0.7.0](https://github.com/duriantaco/ca9/compare/v0.6.0...v0.7.0) (2026-11-07)


### Features

* **supply-chain:** detect range-only malware, review upgrades and audit agent and CI configs ([be1eb6a](https://github.com/duriantaco/ca9/commit/be1eb6a3aa6d347541b81e13c8407cc16acaedac))


### Bug Fixes

* **release:** support core metadata 2.5 uploads ([#38](https://github.com/duriantaco/ca9/issues/38)) ([e9cd206](https://github.com/duriantaco/ca9/commit/e9cd206c4d0000c4b213ef976f8c138e55748f25))

## [0.6.0](https://github.com/duriantaco/ca9/compare/v0.5.0...v0.6.0) (2026-09-26)


### Features

* **supply-chain:** add npm ci enforcement and scanner integrations ([#32](https://github.com/duriantaco/ca9/issues/32)) ([8872537](https://github.com/duriantaco/ca9/commit/8872537f7c1428dec31a26d559bbda433807a021))
* **supply-chain:** add npm lifecycle script auditing ([#34](https://github.com/duriantaco/ca9/issues/34)) ([2f3c7be](https://github.com/duriantaco/ca9/commit/2f3c7be32029bca809a2a279807ae9b60cbebb44))
* **supply-chain:** add secure install control plane ([#35](https://github.com/duriantaco/ca9/issues/35)) ([31171cd](https://github.com/duriantaco/ca9/commit/31171cd57a6d0cec756addcbbb71d18ad30af1cb))
* **supply-chain:** review npm dependency updates and strengthen evidence gates ([#36](https://github.com/duriantaco/ca9/issues/36)) ([b199512](https://github.com/duriantaco/ca9/commit/b199512e168949c0c9bfeb3233191bf2f129ebd9))
* **vet:** review dormant npm publisher handovers ([#37](https://github.com/duriantaco/ca9/issues/37)) ([a494cda](https://github.com/duriantaco/ca9/commit/a494cda3866cb0b0468f9251408eeb5c86683110))

## [0.5.0](https://github.com/duriantaco/ca9/compare/v0.4.0...v0.5.0) (2026-06-27)


### Features

* **supply-chain:** add package feed runtime protections ([#31](https://github.com/duriantaco/ca9/issues/31)) ([65dbdd4](https://github.com/duriantaco/ca9/commit/65dbdd4456be2c11e40668f4bc20f3864a601b21))
* **vet:** flag workflow backdoor payloads ([#29](https://github.com/duriantaco/ca9/issues/29)) ([661b200](https://github.com/duriantaco/ca9/commit/661b200f5c7eeaece1fd7851912a1b7f3122f626))

## [0.4.0](https://github.com/duriantaco/ca9/compare/v0.3.1...v0.4.0) (2026-05-27)


### Features

* **ingest:** add SARIF evidence normalization ([#21](https://github.com/duriantaco/ca9/issues/21)) ([ea44a43](https://github.com/duriantaco/ca9/commit/ea44a43d03972fb0590de1e60e002b30dd4f9c3b))
* **inventory:** add npm package-lock reader ([#19](https://github.com/duriantaco/ca9/issues/19)) ([f63f12f](https://github.com/duriantaco/ca9/commit/f63f12f93bf84a9c928029f72afc6b92d72b73e8))
* **vet:** add malware and workflow incident checks ([#28](https://github.com/duriantaco/ca9/issues/28)) ([0c6d6a1](https://github.com/duriantaco/ca9/commit/0c6d6a1825ceffcc65b64324d5d8aefbd505a0ef))


### Bug Fixes

* **scan:** harden evidence defaults ([#17](https://github.com/duriantaco/ca9/issues/17)) ([fa17091](https://github.com/duriantaco/ca9/commit/fa17091ff08164b27b68a0f2e0192304194eaa79))
* **vet:** unstack incident checks from hunt cleanup ([#27](https://github.com/duriantaco/ca9/issues/27)) ([864be3f](https://github.com/duriantaco/ca9/commit/864be3fffdd82aab0018c868133b3020d5c809ed))


### Documentation

* **proof:** use generic incident labels ([#18](https://github.com/duriantaco/ca9/issues/18)) ([6f6b322](https://github.com/duriantaco/ca9/commit/6f6b322ec407c8b3c6a9e1a52afba068ca809b59))

## [Unreleased]

### Fixed

- Coverage verdicts preserve valid execution despite malformed ancillary metadata
  and consider positive execution before static import absence. Production
  observations prevent unsupported absence-based suppressions.
- Dependency review retains structural lock errors, inspects known nested and
  lifecycle executable targets, and compares npm module format, directory bins,
  implicit native install hooks, and default entrypoints. Manifest declarations
  remain comparable independently of executable inspection gaps. Report URL
  redaction preserves the identity of hidden changes.
- The npm metadata gateway revalidates required feed evidence for each metadata
  response and reports a blocking evaluation failure instead of silently
  forwarding metadata when configured policy requires blocking.

### Added

- `ca9 vet --scan-publisher-changes` optionally reviews direct npm lockfile
  dependencies for recent publisher handovers after long release gaps using
  public npm metadata. It emits review warnings tied to the locked version.
- `ca9 review --base FILE --head FILE` compares npm v2/v3 dependency updates
  using lockfile occurrence identity, verified release artifacts, lifecycle and
  entry-point declarations, and stable static observations. Markdown and JSON
  reports distinguish new changes from existing findings and keep incomplete
  artifact comparisons explicit.
- `ca9 protect` provides one read-only `ca9.protect.v1` posture report for
  package-manager enforcement coverage, feed state, expiring exceptions,
  package-policy decisions, and local GitHub Actions trust boundaries, with
  table, JSON, Markdown, and SARIF output. The composite GitHub Action now
  supports `command: protect`.
- Runtime preflight now supports local pip `-r` requirements and `-c`
  constraints, including nested repository-bound includes, markers, exact
  constraints, and strong hash evidence. Unsafe sources, cycles, escaping
  paths, and gateway-bypass argument forms fail closed.
- Package policy now supports scoped `[[exceptions]]` with required owner,
  reason, and expiry. Applied exceptions are recorded by `vet`, preflight, and
  npm/PyPI gateways; known-malware decisions remain non-overridable.
- `ca9 scripts audit` (for npm v12, `latest`/GA July 8, 2026) strictly audits every script-bearing npm v2/v3 lockfile occurrence, including non-registry `prepare` hooks, while excluding workspaces and keeping external file sources in review. Malformed or unmaterializable entries hard-error; registry and command identity comes from trusted lock-source evidence. v1 is deny/review-oriented: even hash-verified native-build shapes remain review until executable/GYP provenance is established. Its command emitter requires an exact installed-tree match and trusted identity/version, uses `--allow-scripts-pin` for approvals, and otherwise emits POSIX/PowerShell-compatible comments instead of commands.

- Lockfile-backed runtime preflight for `npm ci` and its clean-install aliases, including direct and transitive package policy checks before npm starts.
- Native Grype and OSV-Scanner JSON report parsers with auto-detection, advisory metadata, mixed-ecosystem handling, fixtures, and integration documentation.
- `ca9 vet --malware-query` now treats explicit malicious-package advisories and malware-labeled GHSA/OSV records as blocking malware findings, including npm packages.
- `ca9 vet --scan-workflows` scans GitHub Actions workflow files for risky `pull_request_target`, OIDC token, broad write-permission, mutable action-ref, cache trust-boundary, and source-clone patterns.

### Changed

- Unknown and non-Python scanner findings remain explicitly inconclusive instead of receiving Python reachability reasoning, and OSV multi-interval affected ranges are preserved.
- Coverage evidence now distinguishes reported statements from missing, partial, empty, or excluded-only affected scope. Strict mode keeps test non-execution inconclusive regardless of overall coverage percentage; balanced dynamic verdicts require explicit statement evidence. OpenVEX exports dynamic verdicts as `under_investigation` rather than `not_affected`.

## [0.3.0] - 2026-05-13

### Added

- Advisory metadata normalization now preserves aliases, CWE/CPE IDs, advisory source URLs, published/modified timestamps, OSV cache freshness, and package URLs across JSON, SARIF, and OpenVEX outputs where input data provides them.
- GitHub Pages documentation deployment workflow with generated sitemap and crawler metadata.

### Changed

- Policy-ignored findings from accepted risks and baselines now remain visible in JSON `ignored_results`, Markdown/HTML ignored-finding sections, SARIF suppressed results, and OpenVEX `ca9.policy_ignored` metadata while staying excluded from exit-code decisions.
- README and docs now describe the current repo-first dependency inventory behavior, current model dataclasses, and API reachability verdict semantics.

## [0.2.0] - 2026-04-26

### Added

- **GitHub Action** - reusable `duriantaco/ca9` composite action for `scan` and `check` workflows, SARIF upload, OpenVEX/action-plan artifacts, accepted risks, baselines, and optional fail-on-findings enforcement.
- **Accepted-risk policy files** - TOML/JSON exceptions with optional version, owner, reason, and expiry fields.
- **Baseline and new-only gating** - `--baseline` and `--new-only` options for gating only newly reachable or inconclusive findings.
- **Markdown and HTML reports** - `--format markdown` and `--format html` for PR comments, build artifacts, and human review.
- **Dependency inventory improvements** - Pipfile/Pipfile.lock support, requirements constraint pinning, and `pyproject.toml` optional dependency parsing.
- **Reachability hints** - statically recoverable dynamic import detection plus Typer command and Celery task entry point detection.
- **Release automation** - manual GitHub release workflow with SemVer validation, version bumping, changelog guard, package build, GitHub release creation, and PyPI trusted publishing.
- **SEO and integration docs** - dedicated pages for OSV, Snyk, Dependabot, Trivy, pip-audit, SARIF, OpenVEX, SBOM, MCP, CI/CD, proof standards, and positioning.
- **Structured docs metadata** - SoftwareApplication and SoftwareSourceCode JSON-LD for the documentation site.
- **Benchmarks and release checklist scaffolding** - reproducible benchmark methodology and release/growth checklist pages.

### Changed

- Expanded PyPI metadata with project URLs and security/search keywords.
- Updated public docs and README to reflect current parser support, CLI options, output formats, exit codes, and optional integrations.
- Wired CLI, SARIF, OpenVEX, and docs structured data to the package version.
- Documented that policy overlays produce filtered reports and summarize ignored findings in warnings.

### Fixed

- Corrected repository and documentation URLs to `duriantaco/ca9`.
- Added warnings for `--new-only` without a usable baseline and for empty accepted-risk files.
- Removed stale documentation claims about supported formats and dependency footprint.

## [0.1.4] - 2026-03-08

### Added

- **MCP server** — `ca9-mcp` exposes ca9 as an MCP tool server with `check_reachability`, `scan_dependencies`, `check_coverage_quality`, and `explain_verdict` tools. Install with `pip install ca9[mcp]`.
- **API call site coverage** — when coverage data is available, ca9 now checks whether specific vulnerable API call sites were executed in tests, not just whether the package was executed.
- **Coverage completeness weighting** — confidence scoring now factors in overall test coverage percentage. High coverage (80%+) makes dynamic absence signals more trustworthy; low coverage reduces their weight.
- **Coverage completeness in evidence** — `coverage_completeness_pct` field added to the Evidence model, surfaced in JSON/SARIF output.
- 34 new tests (349 total).

### Changed

- **Verdict precision for API calls** — when vulnerable API calls are found but call sites are not executed in tests, verdict is now INCONCLUSIVE instead of REACHABLE.
- **Code cleanup** — removed inline ternary expressions across parsers, scanner, CLI, and report modules for readability.
- **Removed AI-generated comments** — stripped redundant phase comments and docstrings from engine.

### Fixed

- **Dead code in `_api_usage_boost`** — ternary assignment was immediately overwritten by an identical if/else block.
- **Report column width** — deduplicated repeated if/else blocks for table column width calculation.

## [0.1.3] - 2026-03-04

### Added

- **Vulnerability intelligence layer** — 21 curated rules across 6 packages (Django, Jinja2, PyYAML, requests, urllib3, Werkzeug) mapping advisories to 46 vulnerable API targets.
- **API-level reachability** — AST-based scanner detects actual calls to vulnerable functions/classes/methods, not just package imports. Resolves aliased imports, attribute chains, and `from X import Y` patterns.
- **API evidence in verdicts** — JSON/SARIF output now includes `api_targets`, `api_usage_seen`, `api_usage_hits` (with file, line, snippet), and `intel_rule_ids`.
- **API-driven verdict upgrades** — finding vulnerable API calls can upgrade a verdict to REACHABLE even without coverage data.
- **API-aware confidence scoring** — API usage boosts reachable confidence (+10–15), strengthens unreachable when no usage found (+8), penalizes contradictions.
- 46 new tests (315 total).
- **Evidence model** — every verdict now carries structured evidence (version range, import status, dependency kind, coverage, affected component source/confidence).
- **Confidence scoring** — verdict-aware 0-100 confidence score. Signals boost or penalize depending on whether they support the verdict direction.
- **Affected component inference** — commit analysis, curated mappings, regex extraction, and class name resolution each produce confidence-scored component matches.
- **OSV caching** — vulnerability details cached to `~/.cache/ca9/osv/` with 24h TTL. Commit file lists cached to `~/.cache/ca9/commits/` with 7-day TTL.
- **Concurrent OSV fetches** — `ThreadPoolExecutor` for parallel vulnerability detail lookups (`--max-osv-workers`, default 8).
- **Offline mode** — `--offline` flag returns results from cache only, no network requests.
- **`--refresh-cache`** — clears OSV cache before fetching.
- **`--show-confidence`** — display confidence score in table output.
- **`--show-evidence-source`** — display evidence extraction source in table output.
- **SARIF fingerprints** — stable `ca9/v1` fingerprints based on `(vuln_id, package, version, verdict)`.
- **SARIF/JSON evidence** — confidence score and full evidence object included in SARIF properties and JSON output.
- **GitHub token support** — `GITHUB_TOKEN` env var for commit fetch rate limit mitigation.
- 55 new tests (260 total).

### Changed

- **PEP 440 version parsing** — replaced naive tuple-based comparison with `packaging.version.Version`. Handles pre-releases, post-releases, dev releases, epochs, and local versions correctly.
- **Parser deduplication** — widened dedupe key from `vuln_id` to `(vuln_id, package_name, package_version)`. Same CVE across different packages is now preserved.
- **Engine refactored to evidence-first** — `collect_evidence()` gathers all signals into an Evidence object, `derive_verdict()` applies deterministic policy on evidence.
- **Bare import no longer over-claims submodule reachability** — `import requests` sets `submodule_imported=None` (unknown) instead of `True`.
- **Commit fetch warnings propagated** — GitHub fetch failures now flow into `Evidence.external_fetch_warnings` and degrade confidence scores.
- **Confidence scoring is verdict-directional** — `package_imported=True` boosts REACHABLE confidence but penalizes UNREACHABLE, and vice versa. Same for `version_in_range`, `coverage_seen`, `submodule_imported`.

### Fixed

- **Python 3.11 f-string syntax error** — ditto marks in table grouping used backslashes inside f-strings, which is only valid in 3.12+.
- **Linting errors** — unused imports, Yoda conditions, non-idiomatic conditionals.
- **Duplicate `extract_affected_component()` call** — was computed twice per vulnerability (once in `collect_evidence`, once in `analyze`). Now computed once and passed through.
- **`--offline` was a no-op** — `_query_from_cache_only()` was a stub. Now scans cache directory and matches cached vulns to requested packages.
- **Version ranges without `introduced` skipped silently** — ranges missing the introduced field were dropped entirely.

## [0.1.1] - 2026-03-02

### Added

- **CI/CD exit codes** — `0` clean, `1` reachable CVEs found, `2` inconclusive only.
- **SARIF 2.1.0 output** — `--format sarif` for GitHub Security tab integration.
- **`.ca9.toml` config file** — auto-discovered from CWD upward, sets default CLI options.
- **Trivy parser** — `ca9 check trivy.json` now works out of the box.
- **pip-audit parser** — `ca9 check pip-audit.json` now works out of the box.
- 42 new tests (205 total).

## [0.1.0] - 2026-02-26

### Added

- **Core verdict engine** with four-state decision tree: `REACHABLE`, `UNREACHABLE_STATIC`, `UNREACHABLE_DYNAMIC`, `INCONCLUSIVE`.
- **Static analysis** via AST import tracing — scans all `.py` files in a repo and checks whether vulnerable packages are imported.
- **Dynamic analysis** via coverage.py JSON data — checks whether vulnerable package code was actually executed during tests.
- **Snyk parser** — parses `snyk test --json` output (single-project and multi-project formats).
- **Dependabot parser** — parses GitHub Dependabot alerts JSON (API export format).
- **Auto-detection** of SCA report format — no need to specify which tool generated the report.
- **PyPI-to-import name mapping** for ~30 common packages with mismatched names (Pillow/PIL, PyYAML/yaml, scikit-learn/sklearn, etc.).
- **CLI** (`ca9` command) with table and JSON output formats, file output, and coverage data support.
- **Protocol-based parser architecture** — new SCA formats can be added without modifying existing code.
- **Zero runtime dependencies** for library core (stdlib only). CLI requires `click`.
- **59 tests** covering parsers, AST scanner, coverage reader, engine verdicts, CLI, and edge cases.
