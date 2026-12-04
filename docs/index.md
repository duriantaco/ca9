---
title: ca9 | Local Supply-Chain PR & Coding-Agent Gate
description: Local, zero-SaaS supply-chain PR & coding-agent gate: npm/PyPI behavioral upgrade diffs, AI agent/MCP config audits, CI publish-job checks, and Python CVE reachability.
---

# ca9

**Local, zero-SaaS supply-chain PR & coding-agent gate for open-source packages.**

<p align="center">
  <img src="assets/ca9.png" alt="ca9 - local supply-chain defense" width="400">
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <a href="https://mozilla.org/MPL/2.0/"><img src="https://img.shields.io/badge/license-MPL--2.0-blue.svg" alt="License: MPL-2.0"></a>
  <a href="https://pypi.org/project/ca9/"><img src="https://img.shields.io/badge/pypi-ca9-orange.svg" alt="PyPI"></a>
  <img src="https://img.shields.io/badge/Skylos-A%2B%20%2899%29-brightgreen" alt="Skylos A+ (99)">
</p>

CVE scanners say **"0 vulnerabilities"** on zero-day dependency compromises, slopsquatted packages, poisoned `.claude`/`.cursor`/`.vscode` configs, weakened install cooldowns, and vulnerable CI publish jobs. **ca9** runs 100% locally or inside your own CI runner — zero SaaS, zero API keys, zero package code execution — across four real supply-chain trust boundaries.

## Key capabilities

- **PR Behavioral Supply-Chain Review (`ca9 review origin/main...HEAD`)** — Statically diffs npm and PyPI lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`), inspects old/new wheels and tarballs with sanitized unified code diff hunks, checks newly added packages for slopsquatting and Sentinel/OSV malware, catches install-hardening regressions, and flags newly added agent/IDE config risks and credentialed CI publish-job flaws.
- **Coding-Agent Guardrail (`ca9 guard` + `ca9 setup claude|cursor`)** — Deterministic `PreToolUse` hook and MCP server (`ca9-mcp`) intercepting `pip`, `uv`, `uvx`, `npm`, `npx`, `pnpm`, `yarn`, `bun`, and `.claude`/`.cursor`/`.mcp.json` edits before execution.
- **Repo & Agent Trust Posture (`ca9 protect .`)** — Single read-only audit of dependency workflows, malware + Sentinel feeds, committed AI agent/IDE configs (12+ tools), GitHub Actions + GitLab CI publish jobs, and package-manager hardening.
- **Evidence-Backed Python CVE Reachability (`ca9 scan`, `ca9 check`)** — Local static/dynamic triage for Snyk, Dependabot, Trivy, Grype, OSV-Scanner, pip-audit, and OSV.dev with JSON, SARIF, OpenVEX, and CycloneDX/SPDX SBOM enrichment.
- **Minimal core dependencies**: `click`, `packaging`, and `PyYAML` (plus `tomli` on Python 3.10); MCP server is an optional extra (`pip install "ca9[mcp]"`).

## Quick example

```bash
pip install ca9
ca9 feed update

# Review a PR branch across all 4 supply-chain surfaces
ca9 review origin/main...HEAD

# Audit a repo before opening it in Claude Code, Cursor, or CI
ca9 protect .

# Install the deterministic Claude Code PreToolUse hook
ca9 setup claude --install
```

## Common workflows

| Workflow | Command |
|---|---|
| Review a PR branch (deps, hardening, agent configs, CI publish) | `ca9 review origin/main...HEAD` |
| Audit repository & AI agent trust posture | `ca9 protect .` |
| Install coding-agent PreToolUse guardrail | `ca9 setup claude --install` / `ca9 setup cursor --install` |
| Test a package or install command locally | `ca9 guard check "pip install <pkg>"` |
| Run supply-chain vetting & artifact scan | `ca9 vet . --scan-artifacts` |
| Run mediated npm/pip installs | `ca9 run -- npm ci` / `ca9 run -- pip install -r requirements.txt` |
| Scan repository dependency versions via OSV | `ca9 scan --repo .` |
| Analyze SCA reports (Snyk, Dependabot, Trivy, Grype, OSV, pip-audit) | `ca9 check report.json --repo .` |
| Enrich an SBOM with reachability verdicts | `ca9 enrich-sbom sbom.json --repo . -o sbom.ca9.json` |

## Next steps

- [Install ca9](getting-started/installation.md)
- [Where ca9 fits](guide/positioning.md)
- [Dependency & PR review](guide/dependency-review.md)
- [GitHub Action PR reviewer](integrations/github-action.md)
- [MCP server](integrations/mcp.md)
- [Incident replay coverage](proof/incident-coverage.md)
