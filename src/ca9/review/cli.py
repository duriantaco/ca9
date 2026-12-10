"""Click entry point for dependency update and PR supply-chain reviews."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import click

from ca9.review.pr_diff import review_git_diff
from ca9.review.pr_render import write_pr_json, write_pr_markdown, write_pr_table
from ca9.review.render import write_json, write_markdown


def _parse_git_range(
    git_range: str | None,
    base_ref: str | None,
    head_ref: str | None,
    merge_base_flag: bool | None,
) -> tuple[str, str | None, bool]:
    if git_range:
        if base_ref or head_ref:
            raise click.UsageError("Use either a positional GIT_RANGE or --base-ref/--head-ref.")
        if "..." in git_range:
            left, right = git_range.split("...", 1)
            use_mb = True if merge_base_flag is None else merge_base_flag
            return left.strip(), right.strip() or None, use_mb
        if ".." in git_range:
            left, right = git_range.split("..", 1)
            use_mb = False if merge_base_flag is None else merge_base_flag
            return left.strip(), right.strip() or None, use_mb
        return git_range.strip(), None, bool(merge_base_flag)
    return (base_ref or "HEAD"), head_ref, bool(merge_base_flag)


def _normalize_https_origin(value: str) -> str:
    raw = value.strip()
    if not raw:
        return ""
    return raw if "://" in raw else f"https://{raw}"


@dataclass(frozen=True)
class _TrustedReviewConfig:
    trusted_registries: tuple[str, ...] = ()
    private_registries: tuple[str, ...] = ()
    internal_packages: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()


def _load_trusted_review_policy(
    policy_path: Path,
    repo_path: Path,
    base_ref: str,
) -> _TrustedReviewConfig:
    """Load review policy settings from ``policy_path`` safely.

    If ``policy_path`` lives inside ``repo_path``, read it from ``base_ref`` so an
    untrusted PR cannot widen ``registries.allow`` or ``review.ignore_paths`` in
    its own diff.
    """
    from ca9.package_policy import validate_package_policy

    def _extract(policy) -> _TrustedReviewConfig:
        return _TrustedReviewConfig(
            trusted_registries=tuple(
                _normalize_https_origin(h) for h in policy.registries.allow if h.strip()
            ),
            private_registries=tuple(
                _normalize_https_origin(h) for h in policy.review.private_registries if h.strip()
            ),
            internal_packages=tuple(
                p.strip() for p in policy.review.internal_packages if p.strip()
            ),
            ignore_paths=tuple(p.strip() for p in policy.review.ignore_paths if p.strip()),
        )

    repo_resolved = repo_path.resolve()
    policy_resolved = policy_path.resolve()
    try:
        rel = policy_resolved.relative_to(repo_resolved).as_posix()
    except ValueError:
        return _extract(validate_package_policy(policy_resolved))

    proc = subprocess.run(
        ["git", "-C", str(repo_resolved), "show", f"{base_ref}:{rel}"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        # Policy file did not exist in base_ref; do not trust PR-added relaxations.
        return _TrustedReviewConfig()
    with TemporaryDirectory(prefix="ca9-review-policy-") as tmp:
        base_policy = Path(tmp) / "ca9.toml"
        base_policy.write_bytes(proc.stdout)
        return _extract(validate_package_policy(base_policy))


@click.command(name="review")
@click.argument("git_range", required=False, metavar="[BASE..HEAD|BASE...HEAD]")
@click.option(
    "--base",
    "base_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Base npm v2/v3 package-lock.json file (lockfile-only comparison mode).",
)
@click.option(
    "--head",
    "head_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Updated npm v2/v3 package-lock.json file (lockfile-only comparison mode).",
)
@click.option(
    "--base-ref",
    default=None,
    help="Base Git ref for PR supply-chain review (default: HEAD against working tree).",
)
@click.option(
    "--head-ref",
    default=None,
    help="Head Git ref for PR supply-chain review (omit to compare against working tree).",
)
@click.option(
    "--merge-base/--no-merge-base",
    "merge_base_flag",
    default=None,
    help="Compare from git merge-base(base, head) (default on for BASE...HEAD).",
)
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    show_default=True,
    help="Repository directory for Git PR review mode.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["json", "markdown", "table"]),
    default="markdown",
    show_default=True,
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--cache-dir",
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for downloaded and verified package artifacts.",
)
@click.option(
    "--trusted-registry",
    "trusted_registries",
    multiple=True,
    metavar="HTTPS_ORIGIN",
    help="Add a trusted HTTPS artifact origin; registry.npmjs.org is trusted by default.",
)
@click.option(
    "--private-registry",
    "private_registries",
    multiple=True,
    metavar="HTTPS_ORIGIN",
    help="Private registry origin (never looked up on public registries).",
)
@click.option(
    "--internal-package",
    "internal_packages",
    multiple=True,
    metavar="PATTERN",
    help="Internal package glob (e.g. acme-*); skipped from public registry lookups.",
)
@click.option(
    "--exclude",
    "exclude_paths",
    multiple=True,
    metavar="GLOB",
    help="Exclude dependency manifest/lockfile paths matching GLOB (e.g. examples/**, demos/**).",
)
@click.option(
    "--no-scan-artifacts",
    is_flag=True,
    help="Compare lock metadata only; changed artifact behavior remains incomplete.",
)
@click.option(
    "--offline",
    is_flag=True,
    help="Do not download artifacts or query registries (Git PR review mode).",
)
@click.option(
    "--context-lines",
    type=click.IntRange(0, 200),
    default=12,
    show_default=True,
    help="Unified diff context lines around behavioral deltas (Git PR review mode).",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional ca9 package policy TOML (read from base ref if inside the repo).",
)
def review_cmd(
    git_range: str | None,
    base_path: Path | None,
    head_path: Path | None,
    base_ref: str | None,
    head_ref: str | None,
    merge_base_flag: bool | None,
    repo_path: Path,
    output_format: str,
    output_path: Path | None,
    cache_dir: Path | None,
    trusted_registries: tuple[str, ...],
    private_registries: tuple[str, ...],
    internal_packages: tuple[str, ...],
    exclude_paths: tuple[str, ...],
    no_scan_artifacts: bool,
    offline: bool,
    context_lines: int,
    policy_path: Path | None,
) -> None:
    """Review dependency behavioral diffs, hardening regressions, agent configs, and CI publish jobs.

    Compares declarations and static observations without executing package code.
    Pass BASE..HEAD or BASE...HEAD (or --base-ref/--head-ref) to run a 4-surface
    supply-chain PR review across npm and PyPI lockfiles, hardening configs,
    agent/IDE configs, and CI publish workflows; or pass --base FILE --head FILE
    to compare two npm lockfiles.

    Exits 0 for a complete pass, 1 for review/block, or 2 for incomplete evidence
    (unless a blocking observation takes precedence) or invalid input.
    """
    if base_path is not None or head_path is not None:
        if base_path is None or head_path is None:
            raise click.UsageError("Both --base and --head are required for lockfile comparison.")
        if output_format == "table":
            raise click.UsageError("Format 'table' is only supported in Git PR review mode.")
        from ca9.review.service import review_lockfiles

        try:
            report = review_lockfiles(
                base_path,
                head_path,
                cache_dir=cache_dir,
                trusted_registries=tuple(
                    dict.fromkeys(("https://registry.npmjs.org", *trusted_registries))
                ),
                scan_artifacts=not no_scan_artifacts,
            )
        except ValueError as exc:
            raise click.UsageError(str(exc)) from None
        except OSError as exc:
            raise click.UsageError(f"Cannot read dependency review inputs: {exc}") from None

        text = write_json(report) if output_format == "json" else write_markdown(report)
        _emit_output(text, output_path)
        raise SystemExit(report.exit_code)

    resolved_base, resolved_head, use_merge_base = _parse_git_range(
        git_range, base_ref, head_ref, merge_base_flag
    )
    if not resolved_base:
        raise click.UsageError("Base Git ref cannot be empty.")

    extra_trusted = [_normalize_https_origin(item) for item in trusted_registries if item.strip()]
    extra_private = [_normalize_https_origin(item) for item in private_registries if item.strip()]
    extra_internal = [item.strip() for item in internal_packages if item.strip()]
    extra_ignores = [item.strip() for item in exclude_paths if item.strip()]
    if policy_path is not None:
        try:
            trusted_cfg = _load_trusted_review_policy(policy_path, repo_path, resolved_base)
        except ValueError as exc:
            raise click.UsageError(str(exc)) from None
        extra_trusted.extend(trusted_cfg.trusted_registries)
        extra_private.extend(trusted_cfg.private_registries)
        extra_internal.extend(trusted_cfg.internal_packages)
        extra_ignores.extend(trusted_cfg.ignore_paths)

    normalized_private = tuple(dict.fromkeys(extra_private))
    normalized_internal = tuple(dict.fromkeys(extra_internal))
    normalized_ignores = tuple(dict.fromkeys(extra_ignores))

    try:
        pr_report = review_git_diff(
            repo_path,
            base_ref=resolved_base,
            head_ref=resolved_head,
            use_merge_base=use_merge_base,
            scan_artifacts=not no_scan_artifacts,
            offline=offline,
            context_lines=context_lines,
            cache_dir=cache_dir,
            trusted_registries=tuple(dict.fromkeys(extra_trusted)),
            private_registries=normalized_private,
            internal_packages=normalized_internal,
            ignore_paths=normalized_ignores,
        )
    except ValueError as exc:
        raise click.UsageError(str(exc)) from None
    except OSError as exc:
        raise click.UsageError(f"Cannot read PR review inputs: {exc}") from None

    if output_format == "json":
        text = write_pr_json(pr_report)
    elif output_format == "table":
        text = write_pr_table(pr_report)
    else:
        text = write_pr_markdown(pr_report)

    _emit_output(text, output_path)
    raise SystemExit(pr_report.exit_code)


def _emit_output(text: str, output_path: Path | None) -> None:
    if output_path is not None:
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise click.ClickException(f"Cannot write dependency review report: {exc}") from None
    else:
        click.echo(text, nl=not text.endswith("\n"))
