# Installation

## Requirements

- Python **3.10** or later

## Install from PyPI

```bash
pip install ca9
```

`ca9` includes the CLI (`click`), PEP 440 parsing (`packaging`), and YAML support (`PyYAML`) out of the box so `ca9 review`, `ca9 protect`, `ca9 guard`, `ca9 vet`, and `ca9 scan` work immediately.

To also install the MCP server (`ca9-mcp`) for Claude Code, Cursor, or other MCP clients:

```bash
pip install "ca9[mcp]"
```

## Install from source

```bash
git clone https://github.com/duriantaco/ca9.git
cd ca9
pip install .
```

## Development install

```bash
pip install -e ".[dev,mcp]"
pre-commit install
```

Or use the Makefile:

```bash
make dev
```

## Verify installation

```bash
ca9 --help
ca9 feed update
```

Core commands include:

- `ca9 review main..HEAD` — 4-surface PR supply-chain review (npm + PyPI behavioral diffs, hardening regressions, agent configs, CI publish jobs)
- `ca9 protect .` — repository, CI publish-job, and AI agent/IDE trust posture audit
- `ca9 guard check "pip install <pkg>"` / `ca9 setup claude --install` — deterministic coding-agent install & config guardrails
- `ca9 vet .` / `ca9 run -- npm ci` / `ca9 scripts audit .` — supply-chain vetting, install mediation, and npm v12 script audits
- `ca9 scan --repo .` / `ca9 check <report.json>` — local Python CVE reachability triage
