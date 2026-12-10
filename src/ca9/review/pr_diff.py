"""Unified 4-surface PR & repo supply-chain diff review (``ca9.pr-review.v1``).

Compares a base and head repository snapshot across:
1. Dependency behavioral upgrade diffs (npm + PyPI via ``ca9.api.review_upgrades``),
   plus local OSV malware feed, hourly Sentinel suspicious releases, and
   slopsquatting/new-package history checks on newly added dependencies.
2. Package-manager and CI hardening regressions (``ca9.api.hardening_regressions``).
3. Newly introduced AI agent / IDE / MCP config risks (``ca9.api.agent_config``).
4. Newly introduced credentialed CI publish-job risks (``ca9.api.audit_workflows``).

Never executes repository or package code and never mutates the working tree.
"""

from __future__ import annotations

import os
import posixpath
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlparse

from ca9 import api
from ca9.review.lock_diff import (
    diff_repo_dependency_files,
    is_supported_dependency_file,
)

PR_REVIEW_SCHEMA = "ca9.pr-review.v1"
MAX_MATERIALIZED_FILE_BYTES = 32 * 1024 * 1024
MAX_HISTORY_LOOKUPS = 25

_HARDENING_FILENAMES = frozenset(
    {
        "package.json",
        ".npmrc",
        "pnpm-workspace.yaml",
        ".yarnrc.yml",
        "bunfig.toml",
        "uv.toml",
        "pyproject.toml",
        "pip.conf",
        "pip.ini",
        "dependabot.yml",
        "dependabot.yaml",
        "renovate.json",
        "renovate.json5",
        ".renovaterc",
        ".renovaterc.json",
        ".renovaterc.json5",
        ".gitlab-ci.yml",
        "action.yml",
        "action.yaml",
    }
)

_AGENT_DIR_NAMES = frozenset(
    {
        ".claude",
        ".cursor",
        ".codex",
        ".gemini",
        ".vscode",
        ".kiro",
        ".zed",
        ".roo",
        ".amazonq",
        ".windsurf",
    }
)

_AGENT_FILENAMES = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "opencode.json",
        "opencode.jsonc",
    }
)

_SKIP_WALK_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_FIXTURE_DEP_DIRS = frozenset(
    {
        "fixtures",
        "__fixtures__",
        "testdata",
        "test_data",
        "test-data",
        "__snapshots__",
    }
)


def _is_fixture_dependency_path(rel_path: str) -> bool:
    """Return True if a lockfile or requirements file lives inside an inert test-fixture dir."""
    parts = [part.lower() for part in PurePosixPath(rel_path).parts[:-1]]
    return any(part in _FIXTURE_DEP_DIRS for part in parts)


def _matches_ignore_path(rel_path: str, patterns: tuple[str, ...]) -> bool:
    """Match repo-relative POSIX paths against maintainer-configured ``ignore_paths`` globs."""
    if not patterns:
        return False
    norm = rel_path.strip().lstrip("./")
    posix = PurePosixPath(norm)
    for raw in patterns:
        pat = raw.strip().lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
            continue
        if fnmatchcase(norm, pat):
            return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if "/" not in pat and any(part == pat for part in posix.parts[:-1]):
            return True
    return False


def _should_skip_dependency_path(rel_path: str, ignore_paths: tuple[str, ...] = ()) -> bool:
    return _is_fixture_dependency_path(rel_path) or _matches_ignore_path(rel_path, ignore_paths)


_BLOCK_AGENT_SIGNALS = frozenset(
    {
        "agent_hook_command",
        "editor_folder_open_task",
        "agent_base_url_override",
        "mcp_server_hidden_path",
    }
)

_PUBLIC_REGISTRY_HOSTS = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
    }
)


@dataclass(frozen=True)
class PRReviewReport:
    """Structured result for a 4-surface supply-chain PR diff review."""

    base_ref: str
    head_ref: str
    repo_path: str
    decision: str
    complete: bool
    exit_code: int
    dependency_pairs: tuple[dict[str, Any], ...] = ()
    upgrade_results: tuple[dict[str, Any], ...] = ()
    upgrade_receipt: dict[str, Any] = field(default_factory=dict)
    feed_malware: tuple[dict[str, Any], ...] = ()
    sentinel_suspicious: tuple[dict[str, Any], ...] = ()
    package_histories: tuple[dict[str, Any], ...] = ()
    hardening_regressions: tuple[dict[str, Any], ...] = ()
    agent_config_findings: tuple[dict[str, Any], ...] = ()
    ci_publish_findings: tuple[dict[str, Any], ...] = ()
    issues: tuple[str, ...] = ()
    scope: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, int]:
        dep_blocks = sum(len(item.get("block") or ()) for item in self.upgrade_results)
        dep_warns = sum(len(item.get("warn") or ()) for item in self.upgrade_results)
        slopsquat_alerts = sum(
            item.get("status") in {"missing", "new", "thin_history"}
            for item in self.package_histories
        )
        return {
            "dependency_changes": len(self.dependency_pairs),
            "dependency_reviewed": sum(
                item.get("status") == "reviewed" for item in self.upgrade_results
            ),
            "dependency_blocks": dep_blocks,
            "dependency_warnings": dep_warns,
            "feed_malware": len(self.feed_malware),
            "sentinel_suspicious": len(self.sentinel_suspicious),
            "new_package_alerts": slopsquat_alerts,
            "hardening_regressions": len(self.hardening_regressions),
            "agent_config_findings": len(self.agent_config_findings),
            "ci_publish_findings": len(self.ci_publish_findings),
            "issues": len(self.issues),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PR_REVIEW_SCHEMA,
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "repo_path": self.repo_path,
            "decision": self.decision,
            "complete": self.complete,
            "exit_code": self.exit_code,
            "scope": dict(self.scope),
            "summary": self.summary(),
            "issues": list(self.issues),
            "dependencies": {
                "pairs": list(self.dependency_pairs),
                "results": list(self.upgrade_results),
                "receipt": dict(self.upgrade_receipt),
                "feed_malware": list(self.feed_malware),
                "sentinel_suspicious": list(self.sentinel_suspicious),
                "package_histories": list(self.package_histories),
            },
            "hardening_regressions": list(self.hardening_regressions),
            "agent_config_findings": list(self.agent_config_findings),
            "ci_publish_findings": list(self.ci_publish_findings),
        }


def review_git_diff(
    repo_path: Path,
    *,
    base_ref: str,
    head_ref: str | None = None,
    use_merge_base: bool = False,
    scan_artifacts: bool = True,
    offline: bool = False,
    context_lines: int = 12,
    identity_diff_bytes: int = 50_000,
    cache_dir: Path | None = None,
    feed_dir: Path | None = None,
    trusted_registries: tuple[str, ...] = (),
    private_registries: tuple[str, ...] = (),
    internal_packages: tuple[str, ...] = (),
    ignore_paths: tuple[str, ...] = (),
) -> PRReviewReport:
    """Compare ``base_ref`` against ``head_ref`` (or working tree) in a Git repository."""
    repo = repo_path.resolve()
    if not repo.is_dir():
        raise ValueError(f"Repository path is not a directory: {repo}")
    _validate_git_ref(repo, base_ref)
    if head_ref is not None and head_ref != "WORKTREE":
        _validate_git_ref(repo, head_ref)

    effective_base = base_ref
    extra_issues: list[str] = []
    if use_merge_base:
        target_for_mb = "HEAD" if (head_ref is None or head_ref == "WORKTREE") else head_ref
        mb = _git_merge_base(repo, base_ref, target_for_mb)
        if mb:
            effective_base = mb

    head_label = head_ref or "WORKTREE"
    changed_paths, diff_issues = _git_changed_paths(repo, effective_base, head_ref)
    extra_issues.extend(diff_issues)

    with TemporaryDirectory(prefix="ca9-pr-review-") as tmp:
        base_dir = Path(tmp) / "base"
        head_dir = Path(tmp) / "head"
        base_dir.mkdir()
        head_dir.mkdir()

        base_entries = _git_list_tree_entries(repo, effective_base)
        base_issues, base_unavailable = _materialize_git_tree(
            repo,
            effective_base,
            base_entries,
            changed_paths,
            base_dir,
            ignore_paths=ignore_paths,
        )

        if head_ref is None or head_ref == "WORKTREE":
            head_issues, head_unavailable = _materialize_worktree_tree(
                repo, changed_paths, head_dir, ignore_paths=ignore_paths
            )
        else:
            head_entries = _git_list_tree_entries(repo, head_ref)
            head_issues, head_unavailable = _materialize_git_tree(
                repo,
                head_ref,
                head_entries,
                changed_paths,
                head_dir,
                ignore_paths=ignore_paths,
            )

        all_dep_files = sorted(
            {
                *_find_dependency_files(base_dir, ignore_paths=ignore_paths),
                *_find_dependency_files(head_dir, ignore_paths=ignore_paths),
            }
        )
        unavailable = base_unavailable | head_unavailable
        dep_paths = [
            path
            for path in all_dep_files
            if path not in unavailable and (not changed_paths or path in changed_paths)
        ]
        return review_repo_trees(
            base_dir,
            head_dir,
            base_ref=base_ref,
            head_ref=head_label,
            repo_path=str(repo),
            dependency_paths=dep_paths,
            extra_issues=[*extra_issues, *base_issues, *head_issues],
            scan_artifacts=scan_artifacts,
            offline=offline,
            context_lines=context_lines,
            identity_diff_bytes=identity_diff_bytes,
            cache_dir=cache_dir,
            feed_dir=feed_dir,
            trusted_registries=trusted_registries,
            private_registries=private_registries,
            internal_packages=internal_packages,
            ignore_paths=ignore_paths,
        )


def review_repo_trees(
    base_dir: Path,
    head_dir: Path,
    *,
    base_ref: str = "base",
    head_ref: str = "head",
    repo_path: str | None = None,
    dependency_paths: list[str] | None = None,
    extra_issues: list[str] | None = None,
    scan_artifacts: bool = True,
    offline: bool = False,
    context_lines: int = 12,
    identity_diff_bytes: int = 50_000,
    cache_dir: Path | None = None,
    feed_dir: Path | None = None,
    trusted_registries: tuple[str, ...] = (),
    private_registries: tuple[str, ...] = (),
    internal_packages: tuple[str, ...] = (),
    ignore_paths: tuple[str, ...] = (),
) -> PRReviewReport:
    """Run the 4-surface PR supply-chain diff directly on two directory snapshots."""
    issues: list[str] = list(extra_issues or ())

    # 1. Dependency lockfile / manifest diff
    if dependency_paths is None:
        dep_paths = sorted(
            {
                *_find_dependency_files(base_dir, ignore_paths=ignore_paths),
                *_find_dependency_files(head_dir, ignore_paths=ignore_paths),
            }
        )
    else:
        dep_paths = [
            path
            for path in dependency_paths
            if not _should_skip_dependency_path(path, ignore_paths)
        ]

    pairs, dependency_issues = diff_repo_dependency_files(base_dir, head_dir, dep_paths)
    issues.extend(dependency_issues)

    # Flag stripped lockfile integrity explicitly as a blocking delta
    stripped_integrity_results: list[dict[str, Any]] = []
    for pair in pairs:
        if pair.get("integrity_removed"):
            stripped_integrity_results.append(
                {
                    "ecosystem": pair["ecosystem"],
                    "name": pair["name"],
                    "old": pair["old"],
                    "new": pair["new"],
                    "status": "reviewed",
                    "basis": "lockfile",
                    "block": [
                        {
                            "kind": "lockfile_integrity_removed",
                            "path": str(pair.get("lockfile") or ""),
                            "line": None,
                            "snippet": "",
                            "detail": "Lockfile integrity hash was removed without changing package version.",
                        }
                    ],
                    "warn": [],
                }
            )

    # 1a. Offline feed malware + hourly Sentinel suspicious checks on changed/added deps
    feed_malware, sentinel_suspicious, feed_issues, feed_tampered = _check_feed_for_pairs(
        pairs,
        feed_dir=feed_dir,
        require_feed_notice=(offline or not scan_artifacts),
    )
    issues.extend(feed_issues)

    # 1b. Artifact behavioral upgrade diff via ca9.api.review_upgrades
    upgrade_results: list[dict[str, Any]] = list(stripped_integrity_results)
    review_pairs = [p for p in pairs if not p.get("integrity_removed")]
    upgrade_receipt: dict[str, Any] = {
        "schema": "ca9.upgrade_review.v1",
        "pairs": len(pairs),
        "reviewed": len(stripped_integrity_results),
        "skipped": [],
        "complete": True,
    }
    if review_pairs:
        if scan_artifacts and not offline:
            upgrade_options: dict[str, Any] = {
                "network": True,
                "context_lines": context_lines,
                "identity_diff_bytes": identity_diff_bytes,
            }
            if cache_dir is not None:
                upgrade_options["cache_dir"] = str(cache_dir)
            if trusted_registries:
                upgrade_options["trusted_registries"] = list(trusted_registries)
            if private_registries:
                upgrade_options["private_registries"] = list(private_registries)
            if internal_packages:
                upgrade_options["internal_packages"] = list(internal_packages)
            upgrade_payload = api.review_upgrades(review_pairs, options=upgrade_options)
            upgrade_results.extend(upgrade_payload.get("results") or ())
            upgrade_receipt = dict(upgrade_payload.get("receipt") or upgrade_receipt)
            if not upgrade_receipt.get("complete", True):
                issues.append(
                    "One or more dependency upgrade artifacts could not be fully inspected."
                )
        else:
            reason = "offline" if offline else "artifact_scan_disabled"
            upgrade_receipt = {
                "schema": "ca9.upgrade_review.v1",
                "pairs": len(pairs),
                "reviewed": len(stripped_integrity_results),
                "skipped": [{"reason": reason, "count": len(review_pairs)}],
                "complete": False,
            }
            issues.append(
                f"Dependency artifact behavioral diff skipped ({reason}) for "
                f"{len(review_pairs)} changed package(s)."
            )

    # 1c. Slopsquatting / brand-new / thin-history checks for newly added packages
    package_histories, history_issues = _check_added_package_histories(
        pairs,
        offline=offline,
        cache_dir=cache_dir,
        internal_packages=internal_packages,
        private_registries=private_registries,
    )
    issues.extend(history_issues)

    # 2. Hardening regressions (cooldowns, ignore-scripts, allowScripts, action pinning)
    raw_regressions = api.hardening_regressions(base_dir, head_dir)
    hardening_regressions: list[dict[str, Any]] = []
    for item in raw_regressions:
        if item.get("kind") == "check_failed":
            issues.append(f"Hardening check incomplete: {item.get('detail', 'unknown error')}")
        else:
            hardening_regressions.append(item)

    # 3. Newly introduced AI agent / IDE / MCP config findings
    agent_findings, agent_issues = _diff_agent_configs(base_dir, head_dir)
    issues.extend(agent_issues)

    # 4. Newly introduced credentialed CI publish-job findings
    ci_findings, ci_issues = _diff_ci_workflows(base_dir, head_dir)
    issues.extend(ci_issues)

    # Compute honest overall decision and exit code
    has_block = feed_tampered or _has_blocking_signal(
        upgrade_results=upgrade_results,
        feed_malware=feed_malware,
        sentinel_suspicious=sentinel_suspicious,
        package_histories=package_histories,
        agent_findings=agent_findings,
        ci_findings=ci_findings,
    )
    has_review = _has_review_signal(
        upgrade_results=upgrade_results,
        sentinel_suspicious=sentinel_suspicious,
        package_histories=package_histories,
        hardening_regressions=hardening_regressions,
        agent_findings=agent_findings,
        ci_findings=ci_findings,
    )
    complete = len(issues) == 0 and bool(upgrade_receipt.get("complete", True))

    if has_block:
        decision = "block"
        exit_code = 1
    elif has_review:
        decision = "review"
        exit_code = 1
    elif not complete:
        decision = "incomplete"
        exit_code = 2
    else:
        decision = "pass"
        exit_code = 0

    scope = {
        "executes_package_code": False,
        "ecosystems": ["npm", "pypi"],
        "scan_artifacts": scan_artifacts and not offline,
        "offline": offline,
        "ignore_paths": list(ignore_paths),
        "surfaces": [
            "dependency_upgrades",
            "hardening_regressions",
            "agent_configs",
            "ci_publish_jobs",
        ],
    }

    return PRReviewReport(
        base_ref=base_ref,
        head_ref=head_ref,
        repo_path=repo_path or str(head_dir),
        decision=decision,
        complete=complete,
        exit_code=exit_code,
        dependency_pairs=tuple(pairs),
        upgrade_results=tuple(upgrade_results),
        upgrade_receipt=upgrade_receipt,
        feed_malware=tuple(feed_malware),
        sentinel_suspicious=tuple(sentinel_suspicious),
        package_histories=tuple(package_histories),
        hardening_regressions=tuple(hardening_regressions),
        agent_config_findings=tuple(agent_findings),
        ci_publish_findings=tuple(ci_findings),
        issues=tuple(dict.fromkeys(issues)),
        scope=scope,
    )


def _check_feed_for_pairs(
    pairs: list[dict[str, Any]],
    *,
    feed_dir: Path | None = None,
    require_feed_notice: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], bool]:
    if not pairs:
        return [], [], [], False

    status = api.feed_status(feed_dir=feed_dir)
    if status.get("state") == "tampered":
        return (
            [],
            [],
            [f"Local ca9 package feed is tampered ({status.get('reason')}); refusing to trust it."],
            True,
        )

    pkg_dicts = [
        {
            "ecosystem": pair["ecosystem"],
            "name": pair["name"],
            "version": pair["new"],
            "file": pair.get("lockfile"),
        }
        for pair in pairs
    ]
    malware: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    issues: list[str] = []
    try:
        malware = api.malware_matches(pkg_dicts, feed_dir=feed_dir)
    except api.FeedUnavailable:
        if require_feed_notice and status.get("state") == "missing":
            issues.append(
                "Local malware feed is not installed; run `ca9 feed update` for offline malware checks."
            )
    except Exception as exc:
        issues.append(f"Local malware feed check failed: {exc}")

    # Partition Sentinel checks per ecosystem so one ecosystem missing *-suspicious never aborts the other
    by_eco: dict[str, list[dict[str, Any]]] = {}
    for entry in pkg_dicts:
        eco = str(entry.get("ecosystem") or "").lower()
        if eco in {"npm", "pypi"}:
            by_eco.setdefault(eco, []).append(entry)
    for _eco, eco_entries in sorted(by_eco.items()):
        try:
            suspicious.extend(api.suspicious_matches(eco_entries, feed_dir=feed_dir))
        except api.FeedUnavailable:
            continue
        except Exception as exc:
            issues.append(f"Sentinel suspicious feed check failed: {exc}")

    return malware, suspicious, issues, False


def _is_non_public_url(url: object) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urlparse(url.strip() if "://" in url else f"https://{url.strip()}")
    host = (parsed.hostname or "").lower()
    return bool(host and host not in _PUBLIC_REGISTRY_HOSTS)


def _check_added_package_histories(
    pairs: list[dict[str, Any]],
    *,
    offline: bool,
    cache_dir: Path | None,
    internal_packages: tuple[str, ...],
    private_registries: tuple[str, ...],
) -> tuple[list[dict[str, Any]], list[str]]:
    if offline:
        return [], []
    from ca9.analyzers.supply_chain import internal_pattern_for, registry_matches

    added_pairs = [pair for pair in pairs if pair.get("added")]
    if not added_pairs:
        return [], []

    histories: list[dict[str, Any]] = []
    issues: list[str] = []
    seen: set[tuple[str, str]] = set()
    lookups = 0
    skipped_over_limit = 0
    for pair in added_pairs:
        eco = str(pair["ecosystem"])
        name = str(pair["name"])
        if internal_pattern_for(name, internal_packages) is not None:
            continue
        reg = pair.get("registry")
        resolved = pair.get("resolved")
        if (
            _is_non_public_url(reg)
            or _is_non_public_url(resolved)
            or (isinstance(reg, str) and registry_matches(reg, private_registries))
            or (isinstance(resolved, str) and registry_matches(resolved, private_registries))
        ):
            continue
        key = (eco, name.lower())
        if key in seen:
            continue
        seen.add(key)
        if lookups >= MAX_HISTORY_LOOKUPS:
            skipped_over_limit += 1
            continue
        lookups += 1
        result = api.package_history(eco, name, cache_dir=cache_dir)
        lockfile = str(pair.get("lockfile") or "")
        unverified_registry = reg is None and resolved is None and lockfile.lower().endswith(".txt")
        entry = {
            "ecosystem": eco,
            "name": name,
            "version": pair["new"],
            "lockfile": pair.get("lockfile"),
            **result,
        }
        if entry.get("status") == "missing" and unverified_registry:
            entry["unverified_registry"] = True
            base_reason = str(entry.get("reason") or "Not found on public PyPI.")
            entry["reason"] = (
                f"{base_reason} (Plain requirements.txt without --index-url may reference an "
                "internal package via PIP_EXTRA_INDEX_URL; if internal, add it to [review] "
                "internal_packages in ca9.toml or pass --internal-package.)"
            )
        if entry.get("status") in {"missing", "new", "thin_history"}:
            histories.append(entry)
    if skipped_over_limit:
        issues.append(
            f"New-package history check capped at {MAX_HISTORY_LOOKUPS}; "
            f"{skipped_over_limit} added package(s) were not checked."
        )
    return histories, issues


def _diff_agent_configs(
    base_dir: Path,
    head_dir: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    base_res = api.agent_config(base_dir)
    head_res = api.agent_config(head_dir)
    base_counts = Counter(_agent_finding_key(item) for item in base_res.get("findings") or ())
    new_findings: list[dict[str, Any]] = []
    for item in head_res.get("findings") or ():
        key = _agent_finding_key(item)
        if base_counts[key] > 0:
            base_counts[key] -= 1
        else:
            new_findings.append(item)
    issues: list[str] = []
    for side, inv in (
        ("base", base_res.get("inventory") or {}),
        ("head", head_res.get("inventory") or {}),
    ):
        if inv.get("status") == "partial":
            for err in inv.get("errors") or ():
                issues.append(
                    f"Agent config ({side}) partial: {err.get('file')}: {err.get('reason')}"
                )
    return new_findings, issues


def _agent_finding_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    evidence = finding.get("evidence") or {}
    indexes = tuple(sorted(str(i) for i in (evidence.get("indexes") or ())))
    extras = tuple(
        sorted(
            (str(e.get("package") or ""), str(e.get("version") or ""))
            for e in (evidence.get("extra_packages") or ())
            if isinstance(e, dict)
        )
    )
    return (
        finding.get("signal_type"),
        finding.get("file"),
        finding.get("name"),
        finding.get("action"),
        finding.get("ecosystem"),
        finding.get("version"),
        evidence.get("command"),
        evidence.get("target"),
        evidence.get("url"),
        evidence.get("package"),
        evidence.get("key"),
        indexes,
        extras,
    )


def _diff_ci_workflows(
    base_dir: Path,
    head_dir: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    base_res = api.audit_workflows(base_dir)
    head_res = api.audit_workflows(head_dir)
    base_counts = Counter(_ci_finding_key(item) for item in base_res.get("findings") or ())
    new_findings: list[dict[str, Any]] = []
    for item in head_res.get("findings") or ():
        key = _ci_finding_key(item)
        if base_counts[key] > 0:
            base_counts[key] -= 1
        else:
            new_findings.append(item)

    issues: list[str] = []
    for side, receipt in (
        ("base", base_res.get("receipt") or {}),
        ("head", head_res.get("receipt") or {}),
    ):
        status = receipt.get("status")
        if status == "yaml_unavailable":
            issues.append("CI workflow publish-job audit skipped: PyYAML is not installed.")
            break
        if status == "partial" or receipt.get("truncated"):
            skipped = receipt.get("skipped") or ()
            if skipped:
                for entry in skipped:
                    issues.append(
                        f"CI workflow ({side}) partial: {entry.get('file')}: {entry.get('reason')}"
                    )
            else:
                issues.append(f"CI workflow ({side}) audit was partial or truncated.")
    return new_findings, issues


def _ci_finding_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    evidence = finding.get("evidence") or {}
    tools = tuple(
        sorted(
            (str(t.get("name") or ""), str(t.get("route") or ""), str(t.get("manager") or ""))
            for t in (evidence.get("tools") or ())
            if isinstance(t, dict)
        )
    )
    jobs = tuple(
        sorted(
            (str(j.get("job") or ""), str(j.get("environment") or ""))
            for j in (evidence.get("jobs") or ())
            if isinstance(j, dict)
        )
    )
    routes = tuple(sorted(str(r) for r in (evidence.get("routes") or ())))
    return (
        finding.get("signal_type"),
        finding.get("file"),
        finding.get("name"),
        finding.get("action"),
        finding.get("severity"),
        finding.get("title"),
        tools,
        evidence.get("host"),
        evidence.get("replaces_source"),
        evidence.get("used_by_publish_step"),
        routes,
        jobs,
    )


def _has_blocking_signal(
    *,
    upgrade_results: list[dict[str, Any]],
    feed_malware: list[dict[str, Any]],
    sentinel_suspicious: list[dict[str, Any]],
    package_histories: list[dict[str, Any]],
    agent_findings: list[dict[str, Any]],
    ci_findings: list[dict[str, Any]],
) -> bool:
    if feed_malware:
        return True
    if any(item.get("action") == "block" for item in sentinel_suspicious):
        return True
    if any(item.get("block") for item in upgrade_results):
        return True
    if any(
        item.get("status") == "missing" and not item.get("unverified_registry")
        for item in package_histories
    ):
        return True
    if any(
        item.get("signal_type") in _BLOCK_AGENT_SIGNALS
        or (item.get("severity") in {"CRITICAL", "HIGH"} and item.get("action") == "block")
        for item in agent_findings
    ):
        return True
    return any(item.get("action") == "block" for item in ci_findings)


def _has_review_signal(
    *,
    upgrade_results: list[dict[str, Any]],
    sentinel_suspicious: list[dict[str, Any]],
    package_histories: list[dict[str, Any]],
    hardening_regressions: list[dict[str, Any]],
    agent_findings: list[dict[str, Any]],
    ci_findings: list[dict[str, Any]],
) -> bool:
    if any(item.get("warn") for item in upgrade_results):
        return True
    if sentinel_suspicious:
        return True
    if any(
        item.get("status") in {"new", "thin_history"}
        or (item.get("status") == "missing" and item.get("unverified_registry"))
        for item in package_histories
    ):
        return True
    if hardening_regressions:
        return True
    if agent_findings:
        return True
    return bool(ci_findings)


def _validate_git_ref(repo: Path, ref: str) -> None:
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid Git ref: {ref!r}")
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"Git ref not found in {repo}: {ref}")


def _git_merge_base(repo: Path, base_ref: str, head_ref: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "merge-base", base_ref, head_ref],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return None


def _git_changed_paths(
    repo: Path, base_ref: str, head_ref: str | None
) -> tuple[set[str], list[str]]:
    cmd = ["git", "-C", str(repo), "diff", "--no-renames", "--name-only", "-z", base_ref]
    if head_ref is not None and head_ref != "WORKTREE":
        cmd.append(head_ref)
    cmd.append("--")
    proc = subprocess.run(cmd, capture_output=True, check=False)
    issues: list[str] = []
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        issues.append(
            f"git diff failed ({err or proc.returncode}); falling back to full tree scan."
        )
        return set(), issues
    paths = {
        item.decode("utf-8", errors="surrogateescape")
        for item in proc.stdout.split(b"\x00")
        if item
    }
    if head_ref is None or head_ref == "WORKTREE":
        untracked = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            check=False,
        )
        if untracked.returncode == 0:
            for item in untracked.stdout.split(b"\x00"):
                if item:
                    paths.add(item.decode("utf-8", errors="surrogateescape"))
    return paths, issues


def _git_list_tree_entries(repo: Path, ref: str) -> dict[str, str]:
    """Return mapping of repo-relative path -> git mode ('100644', '120000', etc.)."""
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "-z", ref],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    entries: dict[str, str] = {}
    for record in proc.stdout.split(b"\x00"):
        if not record or b"\t" not in record:
            continue
        meta, raw_path = record.split(b"\t", 1)
        mode = meta.split(b" ", 1)[0].decode("ascii", errors="ignore")
        rel_path = raw_path.decode("utf-8", errors="surrogateescape")
        entries[rel_path] = mode
    return entries


def _is_security_relevant(
    rel_path: str,
    changed_paths: set[str],
    ignore_paths: tuple[str, ...] = (),
) -> bool:
    posix = PurePosixPath(rel_path)
    parts = posix.parts
    if not parts or any(part in _SKIP_WALK_DIRS for part in parts[:-1]):
        return False
    lower_name = posix.name.lower()
    lower_parts = [p.lower() for p in parts]

    # Always materialize requirements*.txt / requirements/*.txt so hardening_regressions sees all of them
    if is_supported_dependency_file(rel_path):
        if _should_skip_dependency_path(rel_path, ignore_paths):
            return False
        if posix.suffix.lower() == ".txt":
            return True
        return (not changed_paths) or (rel_path in changed_paths)
    if lower_name in _HARDENING_FILENAMES or lower_name in _AGENT_FILENAMES:
        return True
    if lower_name.endswith(".code-workspace"):
        return True
    if any(part in _AGENT_DIR_NAMES for part in lower_parts[:-1]):
        return True
    if (
        len(parts) >= 2
        and lower_parts[0] == ".github"
        and lower_parts[1] in {"workflows", "actions"}
    ):
        return True
    return posix.suffix.lower() in {".yml", ".yaml"} and (
        lower_name in {"action.yml", "action.yaml"} or rel_path in changed_paths
    )


def _is_symlink_relevant(rel_path: str) -> bool:
    """Any symlink whose path itself is an agent dir/file, hardening file, or lockfile."""
    posix = PurePosixPath(rel_path)
    lower_name = posix.name.lower()
    lower_parts = [p.lower() for p in posix.parts]
    return (
        lower_name in _AGENT_DIR_NAMES
        or lower_name in _AGENT_FILENAMES
        or lower_name in _HARDENING_FILENAMES
        or lower_name.endswith(".code-workspace")
        or any(part in _AGENT_DIR_NAMES for part in lower_parts[:-1])
        or is_supported_dependency_file(rel_path)
    )


def _safe_dest(root: Path, rel_path: str) -> Path | None:
    posix = PurePosixPath(rel_path)
    if posix.is_absolute() or ".." in posix.parts:
        return None
    dest = (root / Path(*posix.parts)).resolve()
    root_resolved = root.resolve()
    try:
        dest.relative_to(root_resolved)
    except ValueError:
        return None
    return dest


def _resolve_in_repo_link(link_path: str, raw_target: str) -> str | None:
    if not raw_target or raw_target.startswith("/"):
        return None
    parent = posixpath.dirname(link_path)
    joined = (
        posixpath.normpath(posixpath.join(parent, raw_target))
        if parent
        else posixpath.normpath(raw_target)
    )
    if joined in {"", "."} or joined == ".." or joined.startswith("../"):
        return None
    return joined


def _materialize_git_tree(
    repo: Path,
    ref: str,
    entries: dict[str, str],
    changed_paths: set[str],
    dest_root: Path,
    *,
    ignore_paths: tuple[str, ...] = (),
) -> tuple[list[str], set[str]]:
    issues: list[str] = []
    unavailable: set[str] = set()
    # 1. Materialize regular security-relevant files
    to_copy: list[tuple[str, str]] = []  # (git_source_path, dest_rel_path)
    for rel_path, mode in entries.items():
        if mode == "120000":
            if not _is_symlink_relevant(rel_path):
                continue
            target_proc = subprocess.run(
                ["git", "-C", str(repo), "show", f"{ref}:{rel_path}"],
                capture_output=True,
                check=False,
            )
            if target_proc.returncode != 0:
                issues.append(f"Could not read {ref}:{rel_path} from Git.")
                unavailable.add(rel_path)
                continue
            raw_target = target_proc.stdout.decode("utf-8", errors="replace").strip()
            resolved = _resolve_in_repo_link(rel_path, raw_target)
            if resolved is None:
                issues.append(f"{ref}:{rel_path} symlink escapes repository root.")
                unavailable.add(rel_path)
                continue
            if resolved in entries and entries[resolved] != "120000":
                to_copy.append((resolved, rel_path))
            elif (
                rel_path in changed_paths
                and is_supported_dependency_file(rel_path)
                and _is_security_relevant(rel_path, changed_paths, ignore_paths)
            ):
                issues.append(f"{ref}:{rel_path} dependency symlink does not resolve to a file.")
                unavailable.add(rel_path)
            else:
                # Directory symlink (e.g. `.claude -> docs/cfg`): map children under `rel_path/...`
                prefix = resolved.rstrip("/") + "/"
                for child_path, child_mode in entries.items():
                    if child_mode != "120000" and child_path.startswith(prefix):
                        suffix = child_path[len(prefix) :]
                        to_copy.append((child_path, f"{rel_path}/{suffix}"))
        elif _is_security_relevant(rel_path, changed_paths, ignore_paths):
            to_copy.append((rel_path, rel_path))

    # Also pull any `.yml`/`.yaml` files referenced by local GitLab includes / composite actions
    if ".gitlab-ci.yml" in entries:
        for rel_path, mode in entries.items():
            if mode != "120000" and PurePosixPath(rel_path).suffix.lower() in {".yml", ".yaml"}:
                if (rel_path, rel_path) not in to_copy:
                    to_copy.append((rel_path, rel_path))

    for src_path, dst_rel in dict.fromkeys(to_copy):
        dest = _safe_dest(dest_root, dst_rel)
        if dest is None:
            continue
        proc = subprocess.run(
            ["git", "-C", str(repo), "show", f"{ref}:{src_path}"],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            issues.append(f"Could not read {ref}:{src_path} from Git.")
            unavailable.add(dst_rel)
            continue
        if len(proc.stdout) > MAX_MATERIALIZED_FILE_BYTES:
            issues.append(f"{ref}:{src_path} exceeds size cap and was skipped.")
            unavailable.add(dst_rel)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(proc.stdout)
    return issues, unavailable


def _materialize_worktree_tree(
    repo: Path,
    changed_paths: set[str],
    dest_root: Path,
    *,
    ignore_paths: tuple[str, ...] = (),
) -> tuple[list[str], set[str]]:
    issues: list[str] = []
    unavailable: set[str] = set()
    repo_resolved = repo.resolve()
    candidates = _list_worktree_files(repo)
    has_gitlab = ".gitlab-ci.yml" in candidates

    to_copy: list[tuple[Path, str]] = []
    for rel_path in candidates:
        src = repo / rel_path
        if src.is_symlink():
            if not _is_symlink_relevant(rel_path):
                continue
            try:
                resolved = src.resolve()
                resolved.relative_to(repo_resolved)
            except (OSError, RuntimeError, ValueError):
                issues.append(f"Could not resolve {rel_path} symlink within repository root.")
                unavailable.add(rel_path)
                continue
            if resolved.is_file():
                to_copy.append((resolved, rel_path))
            elif (
                rel_path in changed_paths
                and is_supported_dependency_file(rel_path)
                and _is_security_relevant(rel_path, changed_paths, ignore_paths)
            ):
                issues.append(f"{rel_path} dependency symlink does not resolve to a file.")
                unavailable.add(rel_path)
            elif resolved.is_dir():
                for sub_root, sub_dirs, sub_files in os.walk(resolved):
                    sub_dirs[:] = [d for d in sorted(sub_dirs) if d not in _SKIP_WALK_DIRS]
                    for filename in sorted(sub_files):
                        child = Path(sub_root) / filename
                        try:
                            child_res = child.resolve()
                            child_res.relative_to(repo_resolved)
                        except (OSError, ValueError):
                            continue
                        sub_rel = child.relative_to(resolved).as_posix()
                        to_copy.append((child_res, f"{rel_path}/{sub_rel}"))
            continue

        if _is_security_relevant(rel_path, changed_paths, ignore_paths) or (
            has_gitlab and PurePosixPath(rel_path).suffix.lower() in {".yml", ".yaml"}
        ):
            try:
                src_resolved = src.resolve()
                src_resolved.relative_to(repo_resolved)
            except (OSError, ValueError):
                issues.append(f"Skipped path escaping repository root: {rel_path}")
                unavailable.add(rel_path)
                continue
            if src_resolved.is_file():
                to_copy.append((src_resolved, rel_path))

    for src_resolved, dst_rel in to_copy:
        dest = _safe_dest(dest_root, dst_rel)
        if dest is None:
            continue
        try:
            if src_resolved.stat().st_size > MAX_MATERIALIZED_FILE_BYTES:
                issues.append(f"{dst_rel} exceeds size cap and was skipped.")
                unavailable.add(dst_rel)
                continue
            data = src_resolved.read_bytes()
        except OSError as exc:
            issues.append(f"Could not read {dst_rel}: {exc}")
            unavailable.add(dst_rel)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    return issues, unavailable


def _list_worktree_files(repo: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        return sorted(
            {
                item.decode("utf-8", errors="surrogateescape")
                for item in proc.stdout.split(b"\x00")
                if item
            }
        )
    # Fallback when not a git repo
    found: list[str] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in sorted(dirs) if d not in _SKIP_WALK_DIRS]
        base = Path(root)
        for filename in sorted(files):
            found.append((base / filename).relative_to(repo).as_posix())
    return found


def _find_dependency_files(
    root: Path,
    *,
    ignore_paths: tuple[str, ...] = (),
) -> list[str]:
    found: list[str] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in sorted(dirs) if d not in _SKIP_WALK_DIRS]
        base = Path(dirpath)
        for filename in sorted(files):
            rel = (base / filename).relative_to(root).as_posix()
            if is_supported_dependency_file(rel) and not _should_skip_dependency_path(
                rel, ignore_paths
            ):
                found.append(rel)
    return found
