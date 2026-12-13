---
title: Trust, Quietness & Verification
description: How ca9 earns trust without black-box scores, stays silent on clean pull requests, and lets teams verify signal-to-noise on their own repositories and Snyk reports.
---

# Trust, Quietness & Verification

Most teams mute security bots for two opposite reasons:

1. **Alert fatigue** — bots comment on every routine dependency bump or dump dozens of unreachably nested CVEs without proof.
2. **Black-box suppression** — tools claim huge "false-positive reduction" percentages without showing *why* an alert was hidden, or silently suppress real risks when evidence is incomplete.

ca9 is built around a narrower, verifiable contract: **stay silent when a change is clean, show the exact receipt when something matters, and admit `INCONCLUSIVE` whenever proof is missing.**

## Four verifiable trust guarantees

1. **Zero SaaS, zero API keys, zero telemetry** — Everything runs locally or inside your own CI runner. Pass `--offline` on `ca9 review` or `ca9 protect` to verify behavior with zero outbound network calls.
2. **Zero package code execution** — Wheels, sdists, and npm tarballs are hash-verified and unpacked statically; ca9 never executes `setup.py`, `.pth`, or npm `postinstall` hooks.
3. **Zero black-box risk scores** — Every PR finding prints the exact sanitized unified code diff hunk or lockfile/config change; every CVE verdict includes the AST import chain, coverage scope, or exact evidence gap.
4. **Silent on clean PRs by default** — With `comment-pr: "true"`, the GitHub Action defaults to `comment-on: findings`: clean `PASS` PRs receive **zero PR comments** (the audit trail goes to the workflow job summary). If an earlier commit triggered a comment and a later commit fixes it, ca9 automatically updates that sticky comment to a compact `PASS (resolved)` notice.

## Verify quietness on your own repo before enabling PR comments

Instead of trusting vendor benchmarks, replay your own repository's recent commits locally:

```bash
# Fast offline check (hardening regressions, AI agent/IDE configs, CI publish jobs, local feeds)
PYTHONPATH=src python scripts/pr_noise_benchmark.py --repo . --limit 50 --format markdown

# Include npm/PyPI tarball behavioral diffs across merge commits (mirrors GitHub PRs)
PYTHONPATH=src python scripts/pr_noise_benchmark.py --repo . --limit 50 --merges-only --online

# Stress-test across the 12-repo multi-ecosystem corpus (npm, pnpm, Yarn, uv, Poetry, pip)
PYTHONPATH=src python scripts/pr_noise_benchmark.py --corpus scripts/pr_noise_corpus.json --online -f markdown
```

The `--corpus` scorecard aggregates silent-PR rates across all repositories and prints a **Top Triggered Rules** leaderboard so noisy rules surface before release rather than on user repositories.

As an example, replaying the 50 most recent first-parent commits on `ca9` itself at `c77f05bbdf1a` (`--offline` mode):

- **48 / 50 commits (96.0%)** were completely silent under `comment-on: findings` (`pass`).
- **50 / 50 commits (100.0%)** were silent under `comment-on: block` (`0` false blocks, `0` incomplete).
- The **2 `review` alerts** were the exact two PRs that modified CI release/publish workflows (`fc853c3460`, `eb20d991f0`).

## Verify noise reduction on your own Snyk (or Dependabot/Trivy) report

If your team already runs Snyk, Dependabot, Trivy, Grype, OSV-Scanner, or `pip-audit`, you can measure how much noise ca9 actually removes on *your* repository in one command:

```bash
snyk test --json > snyk.json
ca9 check snyk.json --repo . --coverage coverage.json --show-confidence
```

ca9 preserves the input scanner identity and prints an explicit **Triage funnel** plus **Evidence gaps** explaining every finding it refused to suppress:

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

Why this matters:

- `UNREACHABLE (static)` is only emitted when ca9 can establish absence (unaffected version or unimported package backed by installed/repo-`.venv` metadata, wheel `top_level.txt`/`RECORD` metadata, or curated import mappings, with no indirect-use signals).
- `INCONCLUSIVE` is never hidden behind a synthetic "low risk" score — ca9 tells you *exactly* which evidence gap stopped it from suppressing the alert (for example, missing `--coverage` or running outside the project venv).

See [Proof Standards](proof-standards.md) for the exact difference between `strict` (CI default) and `balanced` (local exploration).

## Recommended low-noise CI rollout

Teams adopting `ca9` in GitHub Actions usually roll out in three stages without disrupting developers:

1. **Stage 1 — Ultra-quiet observer (Week 1):**
   Set `comment-pr: "true"`, `comment-on: block`, and `fail-on-findings: "false"`. PRs stay completely silent unless a high-confidence blocker (malware match, `.pth` dropper, disguised binary, etc.) appears.
2. **Stage 2 — Quiet review mode (Week 2):**
   Switch to `comment-on: findings` (the default). Clean PRs still get **zero** PR comments; warnings and incomplete evidence get a single sticky comment with diff hunks that auto-resolves once addressed.
3. **Stage 3 — Enforced gate:**
   Set `fail-on-findings: "true"` once the team has confirmed signal quality on real PRs.

### Handling monorepo examples and internal packages without false blocks

- **Inert test fixtures** under `fixtures/`, `__fixtures__/`, `testdata/`, `test_data/`, `test-data/`, and `__snapshots__/` are ignored automatically for dependency lockfiles/requirements, while real `tests/requirements.txt` files are still scanned.
- **Plain `requirements.txt` internal packages:** If a package added to a plain `requirements.txt` (without an explicit `--index-url`) returns 404 on public PyPI, `ca9 review` emits `REVIEW` instead of a hard `BLOCK` — with a hint to register internal package globs — because many teams inject `PIP_EXTRA_INDEX_URL` only in CI. Lockfiles and explicit public-registry manifests still hard-block on missing packages.
- **Maintainer exclusions (`ca9.toml` or `--exclude`):** Exclude non-production sample directories or declare private packages once on your base branch:

```toml
[review]
ignore_paths = ["examples/**", "demos/**"]
internal_packages = ["acme-*"]
private_registries = ["https://packages.acme.internal/simple"]
```

When passed via `--policy ca9.toml` (or Action input `policy: ca9.toml`), `ca9 review` reads `ca9.toml` strictly from `base_ref` so an untrusted PR cannot widen `ignore_paths` or `internal_packages` in its own diff. For quick exclusions in GitHub Actions, you can also pass `ignore-paths: "examples/**, demos/**"`.

## What ca9 deliberately does NOT claim

Publishing blind spots openly is part of the security contract:

- **Pure business-logic abuse inside already-networked packages (without new external endpoints/recipients):** While newly hardcoded external `bcc` recipients (like `phan@giftshop.club` in `postmark-mcp` 1.0.16) now trigger `new_exfiltration_host`, arbitrary logic tampering that reuses existing legitimate endpoints or RFC 2606 placeholders remains outside static behavioral proof.
- **Dynamic execution of obfuscated code or native binaries:** Because ca9 never executes package code, new native binaries are surfaced as `new_native_binary` warnings and uninspectable files leave comparisons explicitly incomplete rather than pretending to prove safety.
- **Test non-execution as proof of unreachability:** Under `strict` mode (and in OpenVEX exports), unobserved test execution stays `INCONCLUSIVE` / `under_investigation`.
- **Reviewed false positives:** Public Sentinel false positives are tracked openly in `sentinel/allow.json`; see [Incident Replay Coverage](../proof/incident-coverage.md) and [Benchmarks](../benchmarks.md) for reproducible harnesses and known gaps.
