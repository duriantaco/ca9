---
title: ca9 MCP Server
description: Run ca9 supply-chain package vetting, behavioral upgrade diffs, agent-config audits, and Python CVE reachability directly from Claude Code, Cursor, and other MCP clients.
---

# MCP Server

ca9 ships an MCP server (`ca9-mcp`) so coding agents and IDE assistants can vet packages before installing, diff dependency upgrade behavior, audit repo/agent trust posture, pin MCP servers, and triage Python CVEs locally without SaaS API keys.

```bash
pip install "ca9[mcp]"
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "ca9": {
      "command": "ca9-mcp"
    }
  }
}
```

For deterministic install-time blocking in Claude Code or Cursor (independent of model compliance), pair `ca9-mcp` with `ca9 setup claude --install` or `ca9 setup cursor --install`.

## Available tools

### Supply-chain & agent defense

| Tool | Purpose |
|---|---|
| `vet_package` | Vet an npm or PyPI package before install (OSV malware, Sentinel zero-day feed, slopsquatting/new-package history, brand impersonation, release-age cooldown, npm/PyPI provenance). |
| `review_dependency_upgrade` | Statically diff old and new npm/PyPI artifacts and return behavioral deltas plus sanitized unified code diff hunks. |
| `review_pr_supply_chain` | Run the 4-surface PR supply-chain diff (lockfiles, hardening regressions, agent configs, CI publish jobs). |
| `audit_agent_configs` | Scan `.claude`, `.cursor`, `.codex`, `.gemini`, `.vscode`, `.mcp.json`, and related configs for risky hooks, base-URL overrides, and unpinned MCP servers. |
| `audit_repo_trust` | Run the full `ca9 protect` trust posture audit on a repository. |
| `pin_mcp_server` | Parse an MCP server launch command (`npx`, `uvx`, `docker`, etc.) and return an exact pinned argv. |

### CVE reachability, VEX & SBOM

| Tool | Purpose |
|---|---|
| `check_reachability` | Analyze a supported SCA report. |
| `scan_dependencies` | Scan repository dependencies through OSV.dev. |
| `check_coverage_quality` | Evaluate coverage evidence quality under strict proof semantics. |
| `explain_verdict` | Explain a specific vulnerability verdict using repository inventory. |
| `generate_vex` | Generate OpenVEX exploitability statements. |
| `generate_remediation_plan` | Generate prioritized remediation actions. |
| `scan_capabilities` | Emit an AI-BOM. |
| `check_blast_radius` | Add capability blast radius to reachable CVEs. |
| `trace_exploit_path` | Trace paths to vulnerable API call sites. |
| `lookup_threat_intel` | Look up EPSS and CISA KEV data. |
| `enrich_sbom` | Enrich a CycloneDX or SPDX SBOM. |
| `ingest_sarif` | Normalize SARIF scanner output into ca9 evidence findings. |
