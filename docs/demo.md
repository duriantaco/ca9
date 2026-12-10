# Demo

ca9 ships with two local demos:

- a Flask reachability demo for CVE noise reduction
- a supply-chain vetting demo for artifact, dependency-confusion, and license gates

Both demos are local fixtures. The supply-chain demo intentionally avoids using a live
malicious repository, so screenshots are reproducible and safe.

## Reachability Demo

### What's in the demo

The demo is a Flask weather dashboard (`demo/app.py`) that intentionally imports a mix of packages — some used, some not — to demonstrate how ca9 distinguishes reachable from unreachable CVEs.

**Dependencies:**

- Flask, requests, pyyaml, colorama (actively used)
- Django, Pygments, sqlparse (imported but not meaningfully used)
- Plus their transitive dependencies

### Running the reachability demo

```bash
cd demo
bash setup_demo.sh
```

This creates a virtual environment, installs the pinned dependencies, and generates coverage data.

```bash
bash run_demo.sh
```

Or run manually:

```bash
# Activate the demo venv
source .venv/bin/activate

# Scan the demo dependency inventory with coverage
ca9 scan --repo . --coverage coverage.json --verbose
```

### What the demo shows (strict vs. balanced)

Because OSV advisories change over time and ca9's default `strict` proof standard refuses to treat test non-execution as proof of unreachability, verdict counts depend on both live advisories and proof mode:

- **Default `--proof-standard strict`:** Flags actively executed vulnerable paths as `REACHABLE`, suppresses provably unimported or unaffected-version packages as `UNREACHABLE (static)`, and keeps imported packages whose vulnerable lines were not executed in tests as `INCONCLUSIVE` — printing the exact evidence gaps at the bottom of the report.
- **Exploratory `--proof-standard balanced`:** Adds scoped `UNREACHABLE (dynamic)` heuristics where the coverage report provides explicit statement evidence for the affected files and zero executions were observed.

See [Proof Standards](guide/proof-standards.md) and [Benchmarks](benchmarks.md) for pinned, reproducible triage numbers.

### Key takeaways

1. **Static analysis alone** suppresses packages that are provably unimported (backed by installed package metadata or curated import mappings, with no indirect-use signals).
2. **Dynamic coverage** confirms which imported packages and vulnerable API call sites actually execute (`REACHABLE`) vs. remain unexecuted.
3. **Honest evidence gaps** — when ca9 cannot prove absence, it reports `INCONCLUSIVE` and summarizes why (missing coverage measurement, guessed import names, or strict test non-execution) rather than silently hiding potential risk.
4. **No guesswork in CI** — use `--proof-standard strict` for CI gates and `--proof-standard balanced` when exploring dynamic coverage locally.

## Supply-Chain Vetting Demo

The supply-chain demo lives in `demo/supply_chain`. It generates a local fixture repo with
a `fyn.lock` and three hash-pinned wheel artifacts:

- `acme-internal`, an internal-looking package resolving from PyPI
- `startup-hook`, a wheel containing suspicious `.pth` startup code
- `license-risk`, a direct dependency declaring `AGPL-3.0-only`

Run it from the repository root:

```bash
bash demo/supply_chain/run_demo.sh
```

The wrapper prints the terminal report and writes `demo/supply_chain/ca9-vet.json`.
The underlying `ca9 vet` command exits `1` because the fixture intentionally contains
blocking findings.

Expected terminal output:

```text
ca9 supply-chain report for .../demo/supply_chain/repo
Packages: 4 | Edges: 3 | Findings: 3 | Block: 3 | Warn: 0
Artifact scans: 3 | Skipped artifacts: 0

Findings:
  [BLOCK] dependency_confusion critical acme-internal@1.0.0
    Possible dependency confusion for acme-internal
  [BLOCK] python-startup-pth-exec critical startup-hook@1.0.0
    Python startup file executes suspicious code in startup-hook
  [BLOCK] denied_license high license-risk@1.0.0
    Denied license for license-risk
```

Manual command:

```bash
cd demo/supply_chain
python3 make_demo.py
PYTHONPATH=../../src CA9_ARTIFACT_CACHE_DIR=.ca9-artifact-cache \
  python3 -m ca9.cli vet \
  --repo repo \
  --scan-artifacts \
  --local-artifact-root artifacts \
  --internal-package 'acme-*' \
  --private-index https://packages.acme.internal/simple \
  --deny-license AGPL-3.0
```
