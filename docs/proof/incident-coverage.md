---
title: Incident Replay Coverage
description: Current ca9 coverage against recent real supply-chain and GitHub token compromise incidents.
---

# Incident Replay Coverage

ca9 now has a neutral replay harness for recent real incidents:

```bash
python scripts/incident_replay.py --strict --format table
```

The harness uses local fixtures under `tests/fixtures/incidents/`. It does not call live
advisory APIs, install packages, import package code, or execute workflow snippets. A
`gap` result is intentional evidence of an unsupported attack surface, not a detection
claim.

## Current Matrix

| Incident class | Current status | Inventory | Malware advisory | Workflow | Source handling |
|---|---:|---:|---:|---:|---|
| PyPI import-time dropper | partial | pass | pass | not applicable | fixture metadata |
| npm SDK package compromise | partial | pass | pass | not applicable | fixture metadata |
| npm package compromise through Actions/OIDC | partial | pass | pass | pass | fixture metadata |
| GitHub token/codebase exfiltration | partial | not applicable | not applicable | pass | fixture metadata |
| GitHub Actions workflow backdoor | partial | not applicable | not applicable | pass | fixture metadata |

Summary for this commit: `0 covered`, `5 partial`, `0 gap`.

## What The Results Mean

- `pass`: current ca9 code detects the fixture evidence through an implemented path.
- `partial`: ca9 detects at least one relevant signal, but misses another signal required
  to make a reliable security decision.
- `gap`: ca9 does not currently cover that attack surface.
- `not applicable`: the incident does not exercise that check.

## Known Gaps

The PyPI import-time dropper case is partial because ca9 can inventory the pinned PyPI
package from `fyn.lock`, classify the GHSA malicious-package advisory as blocking
malware, and run static artifact heuristics when a hash-pinned artifact is available.
It still does not execute packages in a sandbox, so dynamic import-time behavior remains
outside the proof.

The npm package compromise cases are partial because ca9 parses `package-lock.json`
inventory (and `ca9 review` also diffs `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`,
`Pipfile.lock`, and `requirements*.txt`), classifies feed/OSV malicious advisories, verifies
npm SRI tarballs, and statically inspects npm lifecycle/install-time malware patterns.
`ca9 inventory` and `ca9 vet` build transitive graphs for pnpm v9, including the optional
package-manager document. Yarn graph coverage is limited to version comparisons in
`ca9 review`. Artifact inspection uses static analysis.

The Actions/OIDC compromise case now exercises the GitHub Actions workflow scanner for
`pull_request_target`, OIDC token scope, broad write permissions, mutable action refs,
cache trust boundaries, source-clone commands, encoded shell payloads, cloud metadata
probing, and broad credential-file harvest patterns. It remains partial because package
provenance, maintainer compromise, and dynamic npm tarball behavior are separate surfaces.

The workflow-backdoor case is partial because ca9 can flag malicious workflow payload
patterns, but direct push prevention and compromised PAT/deploy-key response
depend on GitHub branch rulesets, CODEOWNER review, token rotation, and audit logs.

The GitHub token/codebase exfiltration case is partial because ca9 can now flag risky
workflow permissions and source-clone commands, but the reported incident was a stolen
GitHub token and codebase exfiltration event, not a dependency CVE or package reachability
case. Full prevention still requires identity, access, audit-log, and incident-response
controls outside ca9.

## Promotion Rule

When ca9 gains a new detector, update the relevant fixture expectation only after the
fixture proves the detector handles the incident evidence. Every public claim should map
to at least one replay fixture or real-repo validation entry.

---

## Verbatim CI Publish-Job Incident Replays (Offline CI Suite)

`tests/test_ci_publish_rules.py` replays **unmodified upstream workflow files** from five
2025–2026 supply-chain compromises on every CI run (`tests/fixtures/ci_incidents/`), exercising
`ca9.api.audit_workflows` (also wired into `ca9 protect` and `ca9 review`):

| Upstream target | Fixture provenance | Key signals proven |
|---|---|---|
| `subquery/subql@506863d` | Verbatim unmodified workflow | Unverified download into publish, dispatchable/unpinned publish pipeline |
| `nrwl/nx@400e3003d7` | Verbatim unmodified workflow | Credentialed publish-job exposure |
| `BerriAI/litellm@8a3aa4d3` | Verbatim unmodified workflow | Unpinned tool in credentialed publish job |
| `TanStack/router@b1c061af` | Verbatim unmodified workflow | OIDC / credentialed publish-job exposure |
| `cap-js/cds-dbs@6f88226615` | Verbatim unmodified workflow | Credentialed publish-job exposure |

Run locally:

```bash
pytest tests/test_ci_publish_rules.py -v
```

## Behavioral Upgrade-Review Replay & Benign False-Positive Eval

`scripts/upgrade_review_eval.py` evaluates `ca9.api.review_upgrades` (the engine behind
`ca9 review [BASE..HEAD]` and `review_dependency_upgrade` in `ca9-mcp`) against:

- **21 real 2025–2026 npm and PyPI compromises** (including `litellm` 1.82.7/1.82.8/1.107.0,
  `axios` 1.14.1 + `plain-crypto-js` 4.2.1, `chalk` 5.6.1, `@subql/common`, `nx` 21.5.0,
  `@tanstack/react-router` 1.169.5, `@cap-js/sqlite` 2.2.2, `@ctrl/tinycolor` 4.1.1,
  `telnyx` 4.87.1, `xinference` 2.6.0, `tensorlake` 0.5.144, `gpsea`, `fetch-page-assets` 1.2.9,
  and an explicit expected-miss control `postmark-mcp` 1.0.16 for pure business-logic BCC exfil).
  **Transparency note:** 20 of the 21 cases pair the real neighboring clean release with an inert
  reconstruction of the compromised payload because registries remove live malware; the canary
  case (`@subql/common`) uses the live artifact.
- **229 benign npm/PyPI releases** (127 popular + 52 held-out + 50 new packages) to measure
  false-positive rates alongside adversarial bypass/evasion unit suites
  (`tests/test_upgrade_review_bypasses.py`, `tests/test_upgrade_review_evasions.py`,
  `tests/test_accuracy_enhancements.py`).
- **Offline adversarial mutation scorecard (`python scripts/upgrade_review_eval.py mutate`):**
  Tests JS and Python exfiltration/file-exec payloads across verbatim baselines and evasion
  mutations (`string_split`, `computed_prop`, `atob_base64`, `from_char_code`, `array_join`)
  plus benign controls — verifying **7/7 verbatim recall**, **11/11 mutated evasion recall**,
  and **0/3 benign false positives** offline. Note: newly hardcoded external `bcc` recipients
  (e.g. `phan@giftshop.club`) now block as `new_exfiltration_host`, while RFC 2606 placeholders
  (`example.invalid`) remain quiet.

## Adversarial Agent & IDE Config Suite

`tests/test_agent_config.py` (138 offline tests) proves `ca9.agent_config` (wired into
`ca9 protect`, `ca9 review`, `ca9 guard`, and `ca9-mcp`) against `.claude`, `.cursor`,
`.codex`, `.gemini`, `.vscode`, `.kiro`, `.zed`, `opencode`, `.roo`, `.windsurf`, `.amazonq`,
and `.mcp.json` attacks including JSONC duplicate-key evasion, symlink traversal, `folderOpen`
transitive tasks, `ANTHROPIC_BASE_URL` hijacking, disguised script extensions, whitespace
padding, unpinned `npx`/`uvx`/`docker` MCP launchers, and AI brand impersonation.
