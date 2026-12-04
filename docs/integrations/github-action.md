---
title: GitHub Action
description: Use the ca9 GitHub Action as a zero-SaaS PR supply-chain reviewer (with sticky PR comments), npm lockfile artifact reviewer, repository/agent trust posture gate, or Python CVE reachability scanner.
---

# GitHub Action

ca9 includes a composite GitHub Action supporting `pr-review`, `review`, `protect`, `scan`, and `check`.

> Always pin third-party actions — including `duriantaco/ca9` — to a full 40-character commit SHA in production workflows. Replace `<CA9_COMMIT_SHA>` below with the release commit SHA you audited.

## 4-Surface PR Supply-Chain Reviewer (`pr-review`, recommended)

Diffs changed npm and PyPI lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`), package-manager install hardening regressions, newly added `.claude`/`.cursor`/`.codex`/`.vscode`/`.mcp.json` risks, and newly added CI publish-job flaws — then posts a single sticky PR comment with sanitized code diff hunks. Works on public and private repos without GitHub Advanced Security.

```yaml
name: ca9 supply-chain PR review

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  pr-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: duriantaco/ca9@<CA9_COMMIT_SHA>
        with:
          command: pr-review
          comment-pr: "true"
          fail-on-findings: "true"
```

When `command: pr-review` runs, `base-ref` defaults to `origin/${{ github.base_ref }}` (with `--merge-base`), `format` defaults to `markdown`, and `output` defaults to `ca9-review.md`. On fork PRs where `GITHUB_TOKEN` is read-only (HTTP 403), the comment step logs a warning and writes the review to the job summary instead of failing the workflow.

## npm Lockfile Artifact Review (`review`)

To review committed npm `package-lock.json` changes strictly against the `pull_request` event's base and head SHAs and append a Markdown summary to the GitHub job summary:

```yaml
name: ca9 npm lockfile review

on:
  pull_request:

permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: duriantaco/ca9@<CA9_COMMIT_SHA>
        with:
          command: review
          format: markdown
          fail-on-findings: "false"
```

`command: review` requires a `pull_request` event, defaults to `json` (`ca9-review.json`) or `markdown` (`ca9-review.md`), skips SARIF upload, and accepts `--no-scan-artifacts` and `--trusted-registry https://...` via `extra-args`.

## Repository & Agent Trust Posture (`protect`)

```yaml
name: ca9 repo trust posture

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  protect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: duriantaco/ca9@<CA9_COMMIT_SHA>
        with:
          command: protect
          repo: .
          policy: ca9.toml
          scan-workflows: "true"
          scan-agent-configs: "true"
          format: sarif
          output: ca9-protect.sarif
          upload-sarif: "true"
          fail-on-findings: "true"
```

Before `protect` or `pr-review` (when `offline` is false), the action installs the hosted malware and Sentinel early-warning feed with `ca9 feed update --require-attestation` using `github.token`. On minimal or self-hosted runners without `gh`, set `require-attestation: "false"` (or `update-feed: "false"` to manage feeds yourself).

## Direct OSV scan with SARIF upload

```yaml
name: ca9

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  reachability:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: duriantaco/ca9@<CA9_COMMIT_SHA>
        with:
          command: scan
          repo: .
          format: sarif
          output: ca9.sarif
          upload-sarif: "true"
```

## Existing SCA report (`check`)

```yaml
- run: snyk test --json > snyk.json
- uses: duriantaco/ca9@<CA9_COMMIT_SHA>
  with:
    command: check
    report: snyk.json
    repo: .
    coverage: coverage.json
    format: sarif
    output: ca9.sarif
```

The action never runs your test suite unless you explicitly set `auto-coverage: "true"`. Only enable it on trusted refs; prefer passing a `coverage.json` produced by your own test step.

## OpenVEX artifact

```yaml
- uses: duriantaco/ca9@<CA9_COMMIT_SHA>
  with:
    command: scan
    repo: .
    format: vex
    output: openvex.json
    upload-sarif: "false"
- uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  with:
    name: ca9-openvex
    path: openvex.json
```
