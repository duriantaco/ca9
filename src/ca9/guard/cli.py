"""Click CLI commands for ``ca9 guard``."""

from __future__ import annotations

import json
import sys
import unicodedata
from pathlib import Path

import click

from ca9.guard.evaluator import (
    GuardReport,
    evaluate_command,
    evaluate_hook_event,
    evaluate_package,
)


def _safe_terminal(value: object) -> str:
    text = str(value)
    return "".join(
        " "
        if ch in "\n\r\t"
        else f"\\u{ord(ch):04x}"
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else ch
        for ch in text
    )


@click.group(name="guard")
def guard_group() -> None:
    """Deterministic supply-chain guardrails for AI coding agents."""


@guard_group.command(name="hook")
@click.option(
    "--client",
    type=click.Choice(["claude", "cursor"]),
    default="claude",
    show_default=True,
    help="Coding-agent hook output protocol.",
)
@click.option(
    "--offline",
    is_flag=True,
    help="Check offline malware/Sentinel feeds and local rules only.",
)
@click.option(
    "--min-age-hours",
    type=click.IntRange(0, 8760),
    default=24,
    show_default=True,
    help="Minimum release age in hours for pinned installs (0 disables).",
)
@click.option(
    "--allow-new-packages",
    is_flag=True,
    help="Downgrade brand-new (<30d) package alerts from block to warn.",
)
@click.option(
    "--strict",
    is_flag=True,
    help="Block warnings such as unpinned npx/uvx, thin history, git/URL installs, and malformed hook input.",
)
@click.option(
    "--internal-package",
    "internal_packages",
    multiple=True,
    help="Internal package glob to skip public registry lookups (repeatable).",
)
@click.option(
    "--private-registry",
    "private_registries",
    multiple=True,
    help="Trusted private registry URL/host (repeatable).",
)
def guard_hook_cmd(
    client: str,
    offline: bool,
    min_age_hours: int,
    allow_new_packages: bool,
    strict: bool,
    internal_packages: tuple[str, ...],
    private_registries: tuple[str, ...],
) -> None:
    """Read a PreToolUse hook event from stdin and emit an allow/ask/deny JSON verdict."""
    raw = sys.stdin.read()
    if not raw.strip():
        if client == "cursor":
            click.echo(json.dumps({"continue": True, "permission": "allow"}))
        return
    try:
        event = json.loads(raw)
    except json.JSONDecodeError as exc:
        click.echo(f"ca9 guard hook: invalid JSON on stdin: {exc}", err=True)
        _emit_hook_error(client, f"Invalid hook input JSON: {exc}", strict=strict)
        return

    try:
        report = evaluate_hook_event(
            event,
            offline=offline,
            min_age_hours=min_age_hours,
            block_new_packages=not allow_new_packages,
            strict=strict,
            internal_packages=internal_packages,
            private_registries=private_registries,
        )
    except Exception as exc:
        click.echo(f"ca9 guard hook: evaluation error: {exc}", err=True)
        _emit_hook_error(client, f"ca9 guard evaluation error: {exc}", strict=strict)
        return

    payload = report.to_cursor_hook_json() if client == "cursor" else report.to_claude_hook_json()
    if payload:
        click.echo(json.dumps(payload))


def _emit_hook_error(client: str, reason: str, *, strict: bool) -> None:
    if client == "cursor":
        if strict:
            click.echo(
                json.dumps(
                    {
                        "continue": False,
                        "permission": "deny",
                        "user_message": reason,
                        "agent_message": reason,
                    }
                )
            )
        else:
            click.echo(json.dumps({"continue": True, "permission": "allow"}))
    elif strict:
        click.echo(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                }
            )
        )


@guard_group.command(name="check")
@click.argument("target")
@click.option(
    "--ecosystem",
    type=click.Choice(["pypi", "npm"]),
    default=None,
    help="Treat TARGET as a package name in this ecosystem instead of a shell command.",
)
@click.option(
    "--version",
    "pkg_version",
    default=None,
    help="Exact package version when --ecosystem is provided.",
)
@click.option(
    "--offline",
    is_flag=True,
    help="Check offline malware/Sentinel feeds and local rules only.",
)
@click.option(
    "--min-age-hours",
    type=click.IntRange(0, 8760),
    default=24,
    show_default=True,
    help="Minimum release age in hours for pinned installs (0 disables).",
)
@click.option(
    "--allow-new-packages",
    is_flag=True,
    help="Downgrade brand-new (<30d) package alerts from block to warn.",
)
@click.option(
    "--strict",
    is_flag=True,
    help="Block warnings such as unpinned npx/uvx, thin history, and git/URL installs.",
)
@click.option(
    "--internal-package",
    "internal_packages",
    multiple=True,
    help="Internal package glob to skip public registry lookups (repeatable).",
)
@click.option(
    "--private-registry",
    "private_registries",
    multiple=True,
    help="Trusted private registry URL/host (repeatable).",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
)
def guard_check_cmd(
    target: str,
    ecosystem: str | None,
    pkg_version: str | None,
    offline: bool,
    min_age_hours: int,
    allow_new_packages: bool,
    strict: bool,
    internal_packages: tuple[str, ...],
    private_registries: tuple[str, ...],
    output_format: str,
    output_path: Path | None,
) -> None:
    """Test ca9 guard against a shell install command or single package name."""
    if ecosystem is not None:
        report = evaluate_package(
            ecosystem,
            target,
            pkg_version,
            offline=offline,
            min_age_hours=min_age_hours,
            block_new_packages=not allow_new_packages,
            strict=strict,
            internal_packages=internal_packages,
            private_registries=private_registries,
        )
    else:
        report = evaluate_command(
            target,
            offline=offline,
            min_age_hours=min_age_hours,
            block_new_packages=not allow_new_packages,
            strict=strict,
            internal_packages=internal_packages,
            private_registries=private_registries,
        )

    text = (
        json.dumps(report.to_dict(), indent=2)
        if output_format == "json"
        else _format_guard_table(report)
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text + "\n", encoding="utf-8")
    else:
        click.echo(text)
    raise SystemExit(report.exit_code)


def _format_guard_table(report: GuardReport) -> str:
    lines = [f"ca9 guard: {report.decision.upper()}"]
    if report.intents:
        names = ", ".join(
            _safe_terminal(f"{i.ecosystem}:{i.name}" + (f"@{i.version}" if i.version else ""))
            for i in report.intents
        )
        lines.append(f"Packages: {names}")
    if not report.findings:
        lines.append("No supply-chain guardrail issues detected.")
        return "\n".join(lines)
    for finding in report.findings:
        lines.append(
            f"  [{finding.action.upper()}] {_safe_terminal(finding.code)} "
            f"{_safe_terminal(finding.target)}: {_safe_terminal(finding.reason)}"
        )
        if finding.remediation:
            lines.append(f"    Fix: {_safe_terminal(finding.remediation)}")
    return "\n".join(lines)
