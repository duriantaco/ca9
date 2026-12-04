---
title: Where ca9 Fits
description: How ca9 differentiates from CVE scanners, commercial SaaS platforms, install firewalls, and single-surface linters as a local, zero-SaaS supply-chain PR & coding-agent gate.
---

# Where ca9 Fits

ca9 is a **local, zero-SaaS supply-chain PR and coding-agent gate** (MPL-2.0, minimal dependencies, zero code execution).

Most supply-chain tools fall into one of four buckets:

| Capability | ca9 | OSV-Scanner / Trivy / Dependabot | Socket (SaaS) | SafeDep Vet | Socket Firewall / Safe Chain | Snyk `mcp-scan` |
|---|---|---|---|---|---|---|
| Runs 100% locally / self-hosted (no SaaS / API key) | **Yes** | Yes | No | Partial | Partial | Yes |
| npm + PyPI behavioral artifact upgrade diff with code hunks | **Yes** (incl. HTTP Range partial wheel checks) | No (CVEs only) | Yes (hosted) | Metadata / OSV | No | No |
| PR lockfile diff across npm, pnpm, Yarn, uv, Poetry, Pipenv, pip | **Yes** (`ca9 review main..HEAD`) | Manifest scan | Yes (GitHub App) | Yes | No | No |
| AI agent & IDE config audit (`.claude`, `.cursor`, `.codex`, `.vscode`, `.mcp.json`) | **Yes** (12+ tools, JSONC dup-key safe) | No | No | No | No | MCP configs |
| Deterministic coding-agent `PreToolUse` hook (slopsquatting + malware + age) | **Yes** (`ca9 guard`, zero API key) | No | API key required | No | Shell wrapper | No |
| Credential-scoped CI publish-job audit (GitHub Actions + GitLab CI) | **Yes** (step-ordered shell dataflow) | No | No | Partial | No | No |
| Install-hardening regression diff (`minimumReleaseAge`, `exclude-newer`, `allowScripts`) | **Yes** | No | No | Policy rules | No | No |
| Python CVE reachability + OpenVEX / SARIF / SBOM | **Yes** | Inventory / Go only | No | No | No | No |

## When ca9 is the best fit

- **PR dependency & trust-boundary review**: You want one local command (`ca9 review main..HEAD`) or GitHub Action (`command: pr-review`, `comment-pr: "true"`) that catches zero-day dependency compromises, slopsquatted new packages, weakened cooldowns, poisoned `.claude`/`.cursor`/`.vscode` configs, and vulnerable publish jobs — with sanitized unified code diff hunks right inside the PR comment.
- **Coding-agent guardrails**: You run Claude Code or Cursor and want a deterministic `PreToolUse` hook (`ca9 setup claude --install`) plus MCP tools (`ca9-mcp`) that stop hallucinated/brand-new/malicious packages and unpinned `npx`/`uvx` launches without paying for a SaaS API key.
- **Pre-open repository trust checks**: You want one read-only command (`ca9 protect .`) before opening an untrusted repo or shipping a release.
- **Evidence-backed Python CVE triage**: You also want strict-mode reachability verdicts and open artifacts (JSON, SARIF, OpenVEX, enriched CycloneDX/SPDX) without uploading source to a vendor platform.
