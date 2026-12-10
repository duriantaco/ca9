"""Replay historical Git commits through ``ca9 review`` to measure PR alert volume.

Single-repo usage:
    PYTHONPATH=src python scripts/pr_noise_benchmark.py --repo . --limit 50
    PYTHONPATH=src python scripts/pr_noise_benchmark.py --repo /path/to/repo --limit 50 --merges-only --online -f markdown

Multi-repo corpus usage (tests ca9 across many diverse ecosystems and lockfiles):
    PYTHONPATH=src python scripts/pr_noise_benchmark.py --corpus scripts/pr_noise_corpus.json --online -f markdown
    PYTHONPATH=src python scripts/pr_noise_benchmark.py --corpus scripts/pr_noise_corpus.json --max-repos 4 --limit 10

By default, replays commits in offline mode (hardening regressions, AI agent/IDE
configs, CI publish jobs, and local feed/Sentinel checks — zero network calls).
Pass ``--online`` to also download and behaviorally diff changed npm/PyPI release
artifacts. Never installs or executes package code.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ca9.review.pr_diff import PRReviewReport, review_git_diff


@dataclass(frozen=True)
class CommitPair:
    parent: str
    commit: str
    subject: str


def list_commit_pairs(
    repo: Path,
    *,
    ref: str = "HEAD",
    limit: int = 50,
    merges_only: bool = False,
) -> list[CommitPair]:
    """Return up to ``limit`` (first-parent, commit) pairs walking back from ``ref``."""
    cmd = [
        "git",
        "-C",
        str(repo),
        "rev-list",
        "--first-parent",
        "--format=%H\t%P\t%s",
        f"--max-count={max(1, limit) + 1}",
    ]
    if merges_only:
        cmd.append("--merges")
    cmd.append(ref)

    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git rev-list failed for {repo} ({ref}): {proc.stderr.strip() or proc.stdout.strip()}"
        )

    pairs: list[CommitPair] = []
    for line in proc.stdout.splitlines():
        if line.startswith("commit "):
            continue
        parts = line.split("\t", 2)
        if len(parts) < 2:
            continue
        sha = parts[0].strip()
        parents = parts[1].strip().split()
        subject = parts[2].strip() if len(parts) == 3 else ""
        if not sha or not parents:
            continue
        pairs.append(CommitPair(parent=parents[0], commit=sha, subject=subject))
        if len(pairs) >= limit:
            break
    return pairs


def _triggered_surfaces(summary: dict[str, Any], decision: str) -> list[str]:
    surfaces: list[str] = []
    if summary.get("feed_malware") or summary.get("sentinel_suspicious"):
        surfaces.append("malware_feed")
    if summary.get("dependency_blocks") or summary.get("dependency_warnings"):
        surfaces.append("dep_behavior")
    if summary.get("new_package_alerts"):
        surfaces.append("new_package")
    if summary.get("hardening_regressions"):
        surfaces.append("hardening")
    if summary.get("agent_config_findings"):
        surfaces.append("agent_config")
    if summary.get("ci_publish_findings"):
        surfaces.append("ci_publish")
    if not surfaces and decision == "incomplete":
        surfaces.append("incomplete_evidence")
    return surfaces


def _triggered_rules(report: PRReviewReport) -> list[str]:
    """Extract distinct rule identifiers that fired on ``report`` for noise attribution."""
    rules: list[str] = []
    for item in report.feed_malware:
        rules.append(f"malware_feed:{item.get('ecosystem') or 'pkg'}")
    for item in report.sentinel_suspicious:
        rules.append(f"sentinel:{item.get('action') or 'warn'}")
    for result in report.upgrade_results:
        for level in ("block", "warn"):
            for delta in result.get(level) or ():
                kind = str(delta.get("kind") or "unknown")
                rules.append(f"dep:{level}:{kind}")
    for item in report.package_histories:
        status = str(item.get("status") or "unknown")
        suffix = ":unverified_txt" if item.get("unverified_registry") else ""
        rules.append(f"new_package:{status}{suffix}")
    for item in report.hardening_regressions:
        rules.append(f"hardening:{item.get('kind') or 'unknown'}")
    for item in report.agent_config_findings:
        rules.append(f"agent_config:{item.get('signal_type') or 'unknown'}")
    for item in report.ci_publish_findings:
        rules.append(f"ci_publish:{item.get('signal_type') or 'unknown'}")
    if not rules and report.decision == "incomplete":
        rules.append("incomplete_evidence")
    return list(dict.fromkeys(rules))


def run_benchmark(
    repo: Path,
    *,
    ref: str = "HEAD",
    limit: int = 50,
    merges_only: bool = False,
    online: bool = False,
    cache_dir: Path | None = None,
    feed_dir: Path | None = None,
    ignore_paths: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Replay historical commits and measure silent-pass vs alerted PR rates."""
    resolved_repo = repo.resolve()
    pairs = list_commit_pairs(resolved_repo, ref=ref, limit=limit, merges_only=merges_only)

    decisions = {"pass": 0, "review": 0, "block": 0, "incomplete": 0}
    surface_hits: dict[str, int] = {}
    rule_hits: dict[str, int] = {}
    rows: list[dict[str, Any]] = []
    dependency_change_commits = 0

    for pair in pairs:
        report = review_git_diff(
            resolved_repo,
            base_ref=pair.parent,
            head_ref=pair.commit,
            scan_artifacts=online,
            offline=not online,
            context_lines=0,
            identity_diff_bytes=0,
            cache_dir=cache_dir,
            feed_dir=feed_dir,
            ignore_paths=ignore_paths,
        )
        summary = report.summary()
        decision = report.decision
        decisions[decision] = decisions.get(decision, 0) + 1
        if summary.get("dependency_changes", 0) > 0:
            dependency_change_commits += 1

        surfaces = _triggered_surfaces(summary, decision)
        for surface in surfaces:
            surface_hits[surface] = surface_hits.get(surface, 0) + 1
        rules = _triggered_rules(report)
        for rule in rules:
            rule_hits[rule] = rule_hits.get(rule, 0) + 1

        rows.append(
            {
                "commit": pair.commit,
                "short_commit": pair.commit[:10],
                "parent": pair.parent,
                "subject": pair.subject,
                "decision": decision,
                "complete": report.complete,
                "would_comment_findings": decision != "pass",
                "would_comment_block": decision == "block",
                "surfaces": surfaces,
                "rules": rules,
                "summary": summary,
                "issues": list(report.issues),
            }
        )

    total = len(rows)
    silent_findings = sum(1 for r in rows if not r["would_comment_findings"])
    silent_block = sum(1 for r in rows if not r["would_comment_block"])
    head_sha = pairs[0].commit if pairs else None

    return {
        "schema_version": "ca9.pr-noise-benchmark.v1",
        "repo": str(resolved_repo),
        "ref": ref,
        "head_commit": head_sha,
        "mode": "online" if online else "offline",
        "merges_only": merges_only,
        "ignore_paths": list(ignore_paths),
        "commits_replayed": total,
        "dependency_change_commits": dependency_change_commits,
        "decisions": decisions,
        "silent_on_findings_count": silent_findings,
        "silent_on_findings_pct": round(silent_findings / total * 100, 1) if total else 0.0,
        "silent_on_block_count": silent_block,
        "silent_on_block_pct": round(silent_block / total * 100, 1) if total else 0.0,
        "surface_hits": dict(sorted(surface_hits.items(), key=lambda item: (-item[1], item[0]))),
        "rule_hits": dict(sorted(rule_hits.items(), key=lambda item: (-item[1], item[0]))),
        "commits": rows,
    }


def _ensure_corpus_checkout(
    entry: dict[str, Any],
    work_dir: Path,
    *,
    depth: int,
) -> Path:
    local_path = entry.get("path")
    if isinstance(local_path, str) and local_path.strip():
        resolved = Path(local_path).expanduser().resolve()
        if not resolved.is_dir():
            raise RuntimeError(f"Local corpus repo not found: {resolved}")
        return resolved

    url = str(entry.get("url") or "").strip()
    name = str(entry.get("name") or "").strip()
    if not url or not name:
        raise RuntimeError(f"Corpus entry must specify 'name' and either 'url' or 'path': {entry}")

    safe_name = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "_" for ch in name)
    target = work_dir / safe_name
    if (target / ".git").is_dir():
        return target

    work_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "git",
        "clone",
        "--quiet",
        "--single-branch",
        f"--depth={max(depth, 5)}",
        url,
        str(target),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git clone failed for {name} ({url}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return target


def run_corpus_benchmark(
    corpus_path: Path,
    *,
    work_dir: Path = Path("/tmp/ca9-pr-noise-corpus"),
    limit_override: int | None = None,
    merges_only_override: bool | None = None,
    online: bool = False,
    max_repos: int | None = None,
    extra_ignore_paths: tuple[str, ...] = (),
    cache_dir: Path | None = None,
    feed_dir: Path | None = None,
) -> dict[str, Any]:
    """Replay historical commits across a multi-repo corpus and aggregate noisy rules."""
    raw = json.loads(corpus_path.read_text(encoding="utf-8"))
    entries = raw.get("repos") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{corpus_path}: expected JSON object with 'repos' array")

    selected = entries[:max_repos] if max_repos is not None else entries
    repo_results: list[dict[str, Any]] = []
    totals = {"pass": 0, "review": 0, "block": 0, "incomplete": 0}
    total_commits = 0
    total_dep_commits = 0
    total_silent_findings = 0
    total_silent_block = 0
    rule_hits: dict[str, int] = {}
    rule_examples: dict[str, list[str]] = {}
    errors: list[dict[str, str]] = []

    for entry in selected:
        name = str(entry.get("name") or entry.get("path") or "unknown")
        eco = str(entry.get("ecosystem") or "mixed")
        lockfile = str(entry.get("lockfile") or "")
        limit = limit_override if limit_override is not None else int(entry.get("limit", 20))
        merges_only = (
            merges_only_override
            if merges_only_override is not None
            else bool(entry.get("merges_only", False))
        )
        entry_ignores = tuple(
            dict.fromkeys(
                [
                    *(str(p) for p in (entry.get("ignore_paths") or ()) if str(p).strip()),
                    *extra_ignore_paths,
                ]
            )
        )
        ref = str(entry.get("ref") or "HEAD")

        try:
            checkout = _ensure_corpus_checkout(entry, work_dir, depth=limit + 15)
            bench = run_benchmark(
                checkout,
                ref=ref,
                limit=limit,
                merges_only=merges_only,
                online=online,
                cache_dir=cache_dir,
                feed_dir=feed_dir,
                ignore_paths=entry_ignores,
            )
        except Exception as exc:
            errors.append({"repo": name, "error": str(exc)})
            repo_results.append(
                {
                    "name": name,
                    "ecosystem": eco,
                    "lockfile": lockfile,
                    "status": "error",
                    "error": str(exc),
                }
            )
            continue

        total_commits += bench["commits_replayed"]
        total_dep_commits += bench["dependency_change_commits"]
        total_silent_findings += bench["silent_on_findings_count"]
        total_silent_block += bench["silent_on_block_count"]
        for key, count in bench["decisions"].items():
            totals[key] = totals.get(key, 0) + count

        for row in bench["commits"]:
            if row["decision"] == "pass":
                continue
            for rule in row.get("rules") or ():
                rule_hits[rule] = rule_hits.get(rule, 0) + 1
                samples = rule_examples.setdefault(rule, [])
                if len(samples) < 3:
                    samples.append(f"{name}@{row['short_commit']}")

        repo_results.append(
            {
                "name": name,
                "ecosystem": eco,
                "lockfile": lockfile,
                "status": "ok",
                "head_commit": bench["head_commit"],
                "commits_replayed": bench["commits_replayed"],
                "dependency_change_commits": bench["dependency_change_commits"],
                "decisions": bench["decisions"],
                "silent_on_findings_count": bench["silent_on_findings_count"],
                "silent_on_findings_pct": bench["silent_on_findings_pct"],
                "silent_on_block_count": bench["silent_on_block_count"],
                "silent_on_block_pct": bench["silent_on_block_pct"],
                "rule_hits": bench["rule_hits"],
                "non_pass_commits": [r for r in bench["commits"] if r["decision"] != "pass"],
            }
        )

    ordered_rules = [
        {"rule": rule, "hits": count, "examples": rule_examples.get(rule, [])}
        for rule, count in sorted(rule_hits.items(), key=lambda item: (-item[1], item[0]))
    ]

    return {
        "schema_version": "ca9.pr-noise-corpus-report.v1",
        "corpus_path": str(corpus_path),
        "mode": "online" if online else "offline",
        "repos_configured": len(selected),
        "repos_succeeded": sum(1 for r in repo_results if r["status"] == "ok"),
        "repos_failed": len(errors),
        "commits_replayed": total_commits,
        "dependency_change_commits": total_dep_commits,
        "decisions": totals,
        "silent_on_findings_count": total_silent_findings,
        "silent_on_findings_pct": (
            round(total_silent_findings / total_commits * 100, 1) if total_commits else 0.0
        ),
        "silent_on_block_count": total_silent_block,
        "silent_on_block_pct": (
            round(total_silent_block / total_commits * 100, 1) if total_commits else 0.0
        ),
        "top_rules": ordered_rules,
        "repos": repo_results,
        "errors": errors,
    }


def _escape_md(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_markdown(data: dict[str, Any]) -> str:
    if data.get("schema_version") == "ca9.pr-noise-corpus-report.v1":
        return render_corpus_markdown(data)

    total = data["commits_replayed"]
    dec = data["decisions"]
    mode = data["mode"]
    head_commit = data.get("head_commit")
    head_label = f"`{head_commit[:12]}`" if head_commit else "empty"
    lines = [
        "# ca9 Historical PR Noise Benchmark",
        "",
        f"- Repository: `{data['repo']}`",
        f"- Tip ref: `{data['ref']}` ({head_label})",
        f"- Scope: {total} commits ({'merge commits only' if data['merges_only'] else 'first-parent commits'}), mode: `{mode}`",
        f"- Commits with lockfile/dependency changes: {data['dependency_change_commits']}",
        "",
        "| Metric | Count | Share |",
        "|---|---:|---:|",
        f"| Silent PRs (`comment-on: findings`) | {data['silent_on_findings_count']} / {total} | {data['silent_on_findings_pct']}% |",
        f"| Silent PRs (`comment-on: block`) | {data['silent_on_block_count']} / {total} | {data['silent_on_block_pct']}% |",
        f"| `pass` (clean) | {dec.get('pass', 0)} | {round(dec.get('pass', 0) / total * 100, 1) if total else 0.0}% |",
        f"| `review` (warning) | {dec.get('review', 0)} | {round(dec.get('review', 0) / total * 100, 1) if total else 0.0}% |",
        f"| `block` (high-risk) | {dec.get('block', 0)} | {round(dec.get('block', 0) / total * 100, 1) if total else 0.0}% |",
        f"| `incomplete` (unfetched/uninspectable) | {dec.get('incomplete', 0)} | {round(dec.get('incomplete', 0) / total * 100, 1) if total else 0.0}% |",
    ]
    if mode == "offline":
        lines.extend(
            [
                "",
                "> Note: Run in `offline` mode (hardening regressions, AI agent/IDE configs, CI publish jobs, and local feeds). "
                "Commits that modify lockfiles are reported as `incomplete` until re-run with `--online` to fetch and diff release artifacts.",
            ]
        )

    flagged = [row for row in data["commits"] if row["decision"] != "pass"]
    if flagged:
        lines.extend(
            [
                "",
                "## Non-Pass Commits (Would Comment Under `comment-on: findings`)",
                "",
                "| Commit | Decision | Surfaces | Rules | Subject |",
                "|---|---|---|---|---|",
            ]
        )
        for row in flagged:
            surfaces = ", ".join(row["surfaces"]) or "—"
            rules = ", ".join(row.get("rules") or ()) or "—"
            lines.append(
                f"| `{row['short_commit']}` | `{row['decision']}` | `{surfaces}` | `{rules}` | {_escape_md(row['subject'])} |"
            )
    else:
        lines.extend(
            [
                "",
                "All replayed commits passed cleanly (0 PR comments under `comment-on: findings`).",
            ]
        )

    return "\n".join(lines) + "\n"


def render_corpus_markdown(data: dict[str, Any]) -> str:
    total = data["commits_replayed"]
    dec = data["decisions"]
    lines = [
        "# ca9 Multi-Repo PR Noise Corpus Scorecard",
        "",
        f"- Corpus: `{data['corpus_path']}`",
        f"- Mode: `{data['mode']}` · Repos: {data['repos_succeeded']} / {data['repos_configured']} succeeded",
        f"- Total commits replayed: **{total}** ({data['dependency_change_commits']} with dependency changes)",
        f"- Silent PRs (`comment-on: findings`): **{data['silent_on_findings_count']} / {total} ({data['silent_on_findings_pct']}%)**",
        f"- Silent PRs (`comment-on: block`): **{data['silent_on_block_count']} / {total} ({data['silent_on_block_pct']}%)**",
        f"- Decisions: `pass={dec.get('pass', 0)}`, `review={dec.get('review', 0)}`, `block={dec.get('block', 0)}`, `incomplete={dec.get('incomplete', 0)}`",
        "",
        "## Per-Repository Breakdown",
        "",
        "| Repo | Ecosystem | Commits | Silent (`findings`) | `pass` | `review` | `block` | `incomplete` |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for repo in data["repos"]:
        if repo["status"] != "ok":
            lines.append(f"| `{repo['name']}` | {repo['ecosystem']} | — | error | — | — | — | — |")
            continue
        d = repo["decisions"]
        lines.append(
            f"| `{repo['name']}` | {repo['ecosystem']} | {repo['commits_replayed']} | "
            f"{repo['silent_on_findings_pct']}% | {d.get('pass', 0)} | {d.get('review', 0)} | "
            f"{d.get('block', 0)} | {d.get('incomplete', 0)} |"
        )

    if data["top_rules"]:
        lines.extend(
            [
                "",
                "## Top Triggered Rules (Audit These First)",
                "",
                "| Rule | Commits | Sample Commits |",
                "|---|---:|---|",
            ]
        )
        for item in data["top_rules"]:
            samples = ", ".join(f"`{s}`" for s in item["examples"])
            lines.append(f"| `{item['rule']}` | {item['hits']} | {samples} |")

    if data["errors"]:
        lines.extend(["", "## Errors", ""])
        for err in data["errors"]:
            lines.append(f"- `{err['repo']}`: {_escape_md(err['error'])}")

    return "\n".join(lines) + "\n"


def render_table(data: dict[str, Any]) -> str:
    if data.get("schema_version") == "ca9.pr-noise-corpus-report.v1":
        total = data["commits_replayed"]
        dec = data["decisions"]
        lines = [
            f"ca9 Multi-Repo PR Noise Corpus ({data['mode']} mode, {data['repos_succeeded']}/{data['repos_configured']} repos, {total} commits)",
            f"  Silent under comment-on=findings: {data['silent_on_findings_count']}/{total} ({data['silent_on_findings_pct']}%)",
            f"  Silent under comment-on=block:    {data['silent_on_block_count']}/{total} ({data['silent_on_block_pct']}%)",
            (
                f"  Decisions: pass={dec.get('pass', 0)}  review={dec.get('review', 0)}  "
                f"block={dec.get('block', 0)}  incomplete={dec.get('incomplete', 0)}"
            ),
        ]
        if data["top_rules"]:
            lines.append("  Top triggered rules:")
            for item in data["top_rules"][:15]:
                samples = ", ".join(item["examples"])
                lines.append(f"    {item['hits']:>3}x  {item['rule']}  ({samples})")
        return "\n".join(lines) + "\n"

    total = data["commits_replayed"]
    dec = data["decisions"]
    lines = [
        f"ca9 PR Noise Benchmark ({data['mode']} mode, {total} commits from {data['ref']})",
        f"  Silent under comment-on=findings: {data['silent_on_findings_count']}/{total} ({data['silent_on_findings_pct']}%)",
        f"  Silent under comment-on=block:    {data['silent_on_block_count']}/{total} ({data['silent_on_block_pct']}%)",
        (
            f"  Decisions: pass={dec.get('pass', 0)}  review={dec.get('review', 0)}  "
            f"block={dec.get('block', 0)}  incomplete={dec.get('incomplete', 0)}"
        ),
    ]
    flagged = [row for row in data["commits"] if row["decision"] != "pass"]
    if flagged:
        lines.append("  Non-pass commits:")
        for row in flagged:
            rules = ", ".join(row.get("rules") or row["surfaces"]) or "-"
            lines.append(
                f"    {row['short_commit']}  [{row['decision'].upper()}]  ({rules})  {row['subject']}"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay historical Git commits through ca9 review to measure PR comment noise."
    )
    parser.add_argument(
        "--repo", type=Path, default=Path("."), help="Path to local Git repository."
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="Path to multi-repo corpus JSON (e.g. scripts/pr_noise_corpus.json).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path("/tmp/ca9-pr-noise-corpus"),
        help="Directory for shallow-cloned corpus repositories (reused across runs).",
    )
    parser.add_argument(
        "--max-repos",
        type=int,
        default=None,
        help="Limit number of repositories processed from --corpus.",
    )
    parser.add_argument(
        "--ref", default="HEAD", help="Git ref to walk backwards from (default: HEAD)."
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Max commits to replay (default: 50 single-repo, or corpus entry limit).",
    )
    parser.add_argument(
        "--merges-only",
        action="store_true",
        help="Only replay merge commits (mirrors GitHub PR merge diffs).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude dependency manifest/lockfile paths matching GLOB (repeatable).",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Download and behaviorally diff changed npm/PyPI artifacts (requires network).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("markdown", "table", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=None, help="Optional output file path."
    )
    args = parser.parse_args(argv)

    ignore_paths = tuple(p.strip() for p in args.exclude if p.strip())
    if args.corpus is not None:
        data = run_corpus_benchmark(
            args.corpus,
            work_dir=args.work_dir,
            limit_override=args.limit,
            merges_only_override=True if args.merges_only else None,
            online=args.online,
            max_repos=args.max_repos,
            extra_ignore_paths=ignore_paths,
        )
    else:
        data = run_benchmark(
            args.repo,
            ref=args.ref,
            limit=50 if args.limit is None else args.limit,
            merges_only=args.merges_only,
            online=args.online,
            ignore_paths=ignore_paths,
        )

    if args.format == "json":
        rendered = json.dumps(data, indent=2) + "\n"
    elif args.format == "table":
        rendered = render_table(data)
    else:
        rendered = render_markdown(data)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
