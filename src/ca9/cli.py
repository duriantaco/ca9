from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:
    import click
    from click.core import ParameterSource
except ImportError:
    print("ca9 CLI requires 'click'. Install with: pip install ca9[cli]", file=sys.stderr)
    sys.exit(1)

from ca9 import __version__
from ca9.artifacts.fetch import DEFAULT_MAX_EXTRACTED_FILES
from ca9.config import find_config, load_config
from ca9.coverage_provider import resolve_coverage
from ca9.engine import analyze
from ca9.guard.cli import guard_group
from ca9.models import Report
from ca9.parsers import detect_parser
from ca9.policy import apply_policy
from ca9.report import write_html, write_json, write_markdown, write_sarif, write_table
from ca9.review.cli import review_cmd
from ca9.vex import write_openvex


def _output_report(
    report,
    output_format: str,
    output_path: Path | None,
    verbose: bool = False,
    show_confidence: bool = False,
    show_evidence_source: bool = False,
) -> None:
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)

    if output_format == "json":
        text = write_json(report)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "markdown":
        text = write_markdown(report)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "html":
        text = write_html(report)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "sarif":
        text = write_sarif(report)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "vex":
        text = write_openvex(report)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "remediation":
        from ca9.remediation import generate_remediation_plan, remediation_plan_to_dict

        plan = generate_remediation_plan(report)
        payload = remediation_plan_to_dict(plan)
        if report.scan_coverage:
            payload["scan_coverage"] = report.scan_coverage.to_dict()
        text = json.dumps(payload, indent=2)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    elif output_format == "action-plan":
        from ca9.action_plan import generate_action_plan, write_action_plan

        plan = generate_action_plan(report)
        text = write_action_plan(plan)
        if output_path:
            output_path.write_text(text)
        else:
            click.echo(text)
    else:
        if output_path:
            with open(output_path, "w") as f:
                write_table(
                    report,
                    f,
                    verbose=verbose,
                    show_confidence=show_confidence,
                    show_evidence_source=show_evidence_source,
                )
        else:
            write_table(
                report,
                sys.stdout,
                verbose=verbose,
                show_confidence=show_confidence,
                show_evidence_source=show_evidence_source,
            )


class DefaultGroup(click.Group):
    def parse_args(self, ctx, args):
        if args and args[0] not in self.commands and not args[0].startswith("-"):
            args = ["check"] + args
        return super().parse_args(ctx, args)


def _load_cli_config() -> dict:
    config_path = find_config()
    if not config_path:
        return {}
    raw = load_config(config_path)
    mapping = {
        "repo": "repo_path",
        "coverage": "coverage_path",
        "format": "output_format",
        "output": "output_path",
        "verbose": "verbose",
        "auto_coverage": "auto_coverage",
        "no_auto_coverage": "no_auto_coverage",
        "proof_standard": "proof_standard",
        "accepted_risks": "accepted_risks_path",
        "baseline": "baseline_path",
        "new_only": "new_only",
    }
    result = {}
    for toml_key, param_name in mapping.items():
        if toml_key in raw:
            val = raw[toml_key]
            if toml_key in ("repo", "coverage", "output", "accepted_risks", "baseline"):
                val = (config_path.parent / val).resolve()
            result[param_name] = val
    return result


@click.group(cls=DefaultGroup)
@click.version_option(__version__, prog_name="ca9")
@click.pass_context
def main(ctx):
    ctx.ensure_object(dict)
    ctx.obj["config"] = _load_cli_config()


def _get_config_default(ctx: click.Context, param_name: str, fallback):
    if ctx.obj:
        config = ctx.obj.get("config", {})
    else:
        config = {}
    return config.get(param_name, fallback)


def _custom_registry_hosts(registries: tuple[str, ...]) -> tuple[str, ...]:
    from ca9.artifacts.fetch import DEFAULT_ARTIFACT_INDEXES

    public = {_registry_host(value) for value in DEFAULT_ARTIFACT_INDEXES}
    return tuple(value for value in registries if _registry_host(value) not in public)


def _registry_host(value: str) -> str:
    from urllib.parse import urlparse

    raw = value.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    return (parsed.hostname or "").lower()


def _resolve_option(ctx: click.Context, option_name: str, current_value):
    if ctx.get_parameter_source(option_name) == ParameterSource.DEFAULT:
        return _get_config_default(ctx, option_name, current_value)
    return current_value


@main.group(name="setup")
def setup_group() -> None:
    """Install opt-in ca9 integrations."""


@setup_group.group(name="ci")
def setup_ci_group() -> None:
    """Set up ca9 CI package-manager shims."""


@setup_ci_group.command(name="print")
def setup_ci_print_cmd() -> None:
    """Print deterministic CI setup commands."""
    from ca9.runtime.ci import ci_setup_print_snippet

    click.echo(ci_setup_print_snippet())


@setup_ci_group.command(name="install")
@click.option(
    "--shim-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Directory where ca9 CI shims should be written.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def setup_ci_install_cmd(shim_dir: Path | None, output_format: str) -> None:
    """Install ca9 CI package-manager shims."""
    from ca9.runtime.ci import format_ci_setup, install_ci_shims

    result = install_ci_shims(shim_dir=shim_dir)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(format_ci_setup(result))


@setup_group.command(name="shell")
@click.option(
    "--print",
    "print_only",
    is_flag=True,
    default=False,
    help="Print the shell setup block without editing profile files.",
)
@click.option(
    "--install",
    "install",
    is_flag=True,
    default=False,
    help="Install shims and add the ca9-managed block to the shell profile.",
)
@click.option(
    "--profile",
    "profile_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Shell profile file to update.",
)
@click.option(
    "--shim-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Directory where ca9 shell shims should be written.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def setup_shell_cmd(
    print_only: bool,
    install: bool,
    profile_path: Path | None,
    shim_dir: Path | None,
    output_format: str,
) -> None:
    """Print or install reversible local shell setup."""
    from ca9.runtime.shell import (
        format_shell_setup,
        install_shell_setup,
        shell_setup_print_snippet,
    )

    if print_only == install:
        raise click.ClickException("choose exactly one of --print or --install")

    if print_only:
        snippet = shell_setup_print_snippet(shim_dir=shim_dir)
        if output_format == "json":
            click.echo(
                json.dumps(
                    {
                        "schema_version": "ca9.shell.print.v1",
                        "snippet": snippet,
                    },
                    indent=2,
                )
            )
        else:
            click.echo(snippet)
        return

    result = install_shell_setup(profile_path=profile_path, shim_dir=shim_dir)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(format_shell_setup(result))


@setup_group.command(name="claude")
@click.option("--print", "print_only", is_flag=True, help="Print hook JSON without editing.")
@click.option("--install", is_flag=True, help="Install the ca9 PreToolUse hook.")
@click.option(
    "--scope",
    type=click.Choice(["user", "project"]),
    default="user",
    show_default=True,
    help="Target ~/.claude/settings.json (user) or .claude/settings.local.json (project).",
)
@click.option(
    "--settings",
    "settings_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Explicit Claude settings JSON path.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
def setup_claude_cmd(
    print_only: bool,
    install: bool,
    scope: str,
    settings_path: Path | None,
    output_format: str,
) -> None:
    """Print or install the ca9 PreToolUse supply-chain guardrail hook for Claude Code."""
    from ca9.guard.setup import (
        claude_setup_snippet,
        default_claude_settings_path,
        install_claude_hook,
    )

    if print_only == install:
        raise click.ClickException("choose exactly one of --print or --install")
    if print_only:
        click.echo(claude_setup_snippet(), nl=False)
        return
    target = settings_path or default_claude_settings_path(scope=scope)
    try:
        result = install_claude_hook(target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(f"Claude Code hook {result.action}: {result.settings_path}")
        if result.backup_path:
            click.echo(f"Backup written to: {result.backup_path}")


@setup_group.command(name="cursor")
@click.option("--print", "print_only", is_flag=True, help="Print hook JSON without editing.")
@click.option("--install", is_flag=True, help="Install the ca9 beforeShellExecution hook.")
@click.option(
    "--scope",
    type=click.Choice(["project", "user"]),
    default="project",
    show_default=True,
    help="Target .cursor/hooks.json (project) or ~/.cursor/hooks.json (user).",
)
@click.option(
    "--path",
    "hooks_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Explicit Cursor hooks.json path.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
def setup_cursor_cmd(
    print_only: bool,
    install: bool,
    scope: str,
    hooks_path: Path | None,
    output_format: str,
) -> None:
    """Print or install the ca9 supply-chain guardrail hook for Cursor."""
    from ca9.guard.setup import (
        cursor_setup_snippet,
        default_cursor_hooks_path,
        install_cursor_hook,
    )

    if print_only == install:
        raise click.ClickException("choose exactly one of --print or --install")
    if print_only:
        click.echo(cursor_setup_snippet(), nl=False)
        return
    target = hooks_path or default_cursor_hooks_path(scope=scope)
    try:
        result = install_cursor_hook(target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(f"Cursor hook {result.action}: {result.settings_path}")
        if result.backup_path:
            click.echo(f"Backup written to: {result.backup_path}")


@main.group(name="teardown")
def teardown_group() -> None:
    """Remove ca9-owned integrations."""


@teardown_group.command(name="shell")
@click.option(
    "--profile",
    "profile_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Shell profile file to update.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def teardown_shell_cmd(profile_path: Path | None, output_format: str) -> None:
    """Remove the ca9-managed shell profile block."""
    from ca9.runtime.shell import format_shell_teardown, teardown_shell_setup

    result = teardown_shell_setup(profile_path=profile_path)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(format_shell_teardown(result))


@teardown_group.command(name="claude")
@click.option(
    "--scope",
    type=click.Choice(["user", "project"]),
    default="user",
    show_default=True,
)
@click.option(
    "--settings",
    "settings_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
def teardown_claude_cmd(
    scope: str,
    settings_path: Path | None,
    output_format: str,
) -> None:
    """Remove the ca9 guard hook from Claude Code settings."""
    from ca9.guard.setup import default_claude_settings_path, teardown_claude_hook

    target = settings_path or default_claude_settings_path(scope=scope)
    try:
        result = teardown_claude_hook(target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(f"Claude Code hook {result.action}: {result.settings_path}")


@teardown_group.command(name="cursor")
@click.option(
    "--scope",
    type=click.Choice(["project", "user"]),
    default="project",
    show_default=True,
)
@click.option(
    "--path",
    "hooks_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
)
def teardown_cursor_cmd(
    scope: str,
    hooks_path: Path | None,
    output_format: str,
) -> None:
    """Remove the ca9 guard hook from Cursor hooks.json."""
    from ca9.guard.setup import default_cursor_hooks_path, teardown_cursor_hook

    target = hooks_path or default_cursor_hooks_path(scope=scope)
    try:
        result = teardown_cursor_hook(target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(f"Cursor hook {result.action}: {result.settings_path}")


@main.group(name="doctor")
def doctor_group() -> None:
    """Check ca9 environment integrations."""


@doctor_group.command(name="ci")
@click.option(
    "--shim-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Directory where ca9 CI shims should be checked.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def doctor_ci_cmd(shim_dir: Path | None, output_format: str) -> None:
    """Check ca9 CI shim installation."""
    from ca9.runtime.ci import doctor_ci, format_ci_doctor

    result = doctor_ci(shim_dir=shim_dir)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(format_ci_doctor(result))
    sys.exit(result.exit_code)


@doctor_group.command(name="shell")
@click.option(
    "--profile",
    "profile_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Shell profile file to check.",
)
@click.option(
    "--shim-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Directory where ca9 shell shims should be checked.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def doctor_shell_cmd(
    profile_path: Path | None,
    shim_dir: Path | None,
    output_format: str,
) -> None:
    """Check ca9 shell setup."""
    from ca9.runtime.shell import doctor_shell, format_shell_doctor

    result = doctor_shell(profile_path=profile_path, shim_dir=shim_dir)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        click.echo(format_shell_doctor(result))
    sys.exit(result.exit_code)


@main.group(name="policy")
def policy_group() -> None:
    """Validate and explain ca9 package policy."""


@policy_group.command(name="validate")
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
def policy_validate_cmd(policy_path: Path | None) -> None:
    """Validate ca9 package policy."""
    from ca9.package_policy import policy_trust_warnings, validate_package_policy

    try:
        policy = validate_package_policy(policy_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None

    source = ", ".join(policy.sources) if policy.sources else "built-in defaults"
    click.echo(f"Policy valid: {source}")
    for warning in policy_trust_warnings(policy):
        click.echo(f"ca9: warning: {warning}", err=True)


@policy_group.command(name="explain")
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def policy_explain_cmd(policy_path: Path | None, output_format: str) -> None:
    """Show the effective ca9 package policy."""
    from ca9.package_policy import load_package_policy, package_policy_explain

    try:
        policy = load_package_policy(policy_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None

    if output_format == "json":
        click.echo(policy.to_json())
    else:
        click.echo(package_policy_explain(policy))


@main.group(name="feed")
def feed_group() -> None:
    """Manage ca9 package intelligence feeds."""


@feed_group.command(name="update")
@click.option(
    "--from",
    "source",
    default=None,
    help=(
        "Feed bundle URL, JSON file, or directory containing snapshot.json. "
        "Defaults to the ca9 hosted feed (override with CA9_FEED_URL)."
    ),
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.option(
    "--allow-downgrade",
    is_flag=True,
    default=False,
    help="Install a snapshot even if it is older than the installed one (rollback).",
)
@click.option(
    "--require-attestation",
    is_flag=True,
    default=False,
    help=(
        "Verify the downloaded bundle with `gh attestation verify` against the ca9 feed "
        "workflow before installing it; fail if gh is missing or verification fails."
    ),
)
def feed_update_cmd(
    source: str | None,
    output_format: str,
    allow_downgrade: bool,
    require_attestation: bool,
) -> None:
    """Install a package intelligence feed snapshot into the local ca9 cache."""
    import os

    from ca9.package_feed import DEFAULT_FEED_URL, FeedError, update_feed_from_source

    resolved_source = source or os.environ.get("CA9_FEED_URL") or DEFAULT_FEED_URL

    try:
        snapshot = update_feed_from_source(
            resolved_source,
            allow_downgrade=allow_downgrade,
            require_attestation=require_attestation,
        )
    except FeedError as exc:
        raise click.ClickException(str(exc)) from None

    if output_format == "json":
        click.echo(
            json.dumps(
                {
                    "schema_version": "ca9.feed.update.v1",
                    "cache_dir": str(snapshot.cache_dir),
                    "source": resolved_source,
                    "attestation_verified": require_attestation,
                    "snapshot": snapshot.to_dict(),
                },
                indent=2,
            )
        )
    else:
        click.echo(f"Feed updated: {snapshot.snapshot_id}")
        click.echo(f"Source: {resolved_source}")
        if require_attestation:
            click.echo("Attestation: verified (gh attestation verify)")
        click.echo(f"Cache: {snapshot.cache_dir}")
        click.echo(f"Expires: {snapshot.expires_at}")


@feed_group.command(name="status")
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
def feed_status_cmd(policy_path: Path | None, output_format: str) -> None:
    """Show local package feed cache status."""
    from ca9.package_feed import feed_status, format_feed_status
    from ca9.package_policy import load_effective_package_policy, load_package_policy

    try:
        package_policy = (
            load_package_policy(policy_path)
            if policy_path is not None
            else load_effective_package_policy()
        )
        status = feed_status(policy=package_policy)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None

    if output_format == "json":
        click.echo(json.dumps(status.to_dict(), indent=2))
    else:
        click.echo(format_feed_status(status))
    sys.exit(status.exit_code)


@main.command(
    name="run",
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Run ca9 preflight only; do not execute the package-manager command.",
)
@click.option(
    "--audit-log",
    "audit_log_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write runtime audit JSONL to this path.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
def run_cmd(
    policy_path: Path | None,
    dry_run: bool,
    audit_log_path: Path | None,
    output_format: str,
    command: tuple[str, ...],
) -> None:
    """Preflight and run supported package-manager install commands."""
    import os

    from ca9.package_policy import (
        load_effective_package_policy,
        policy_trust_warnings,
        validate_package_policy,
    )
    from ca9.runtime.npm_gateway import (
        DEFAULT_NPM_REGISTRY,
        NpmMetadataGateway,
        npm_gateway_child_env,
        should_start_npm_gateway,
    )
    from ca9.runtime.preflight import (
        LedgerEvent,
        child_environment,
        child_process_exited_event,
        child_process_started_event,
        evaluate_runtime_preflight,
        format_preflight,
        gateway_child_command,
        new_ledger_session_id,
        preflight_ledger_events,
        primary_registry_url,
        runtime_release_age_policy,
        session_ended_event,
    )
    from ca9.runtime.pypi_gateway import (
        DEFAULT_PYPI_UPSTREAM,
        PyPISimpleGateway,
        pypi_gateway_child_env,
        should_start_pypi_gateway,
    )

    if not command:
        raise click.ClickException("ca9 run needs a command after --")

    try:
        package_policy = (
            validate_package_policy(policy_path)
            if policy_path is not None
            else load_effective_package_policy(cwd=Path.cwd())
        )
        package_policy, release_age_defaulted = runtime_release_age_policy(package_policy)
        preflight = evaluate_runtime_preflight(
            command,
            package_policy,
            env=dict(os.environ),
            release_age_defaulted=release_age_defaulted,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None

    if output_format != "json":
        # JSON output carries these in its "warnings" list instead.
        for warning in preflight.warnings:
            click.echo(f"ca9: warning: {warning}", err=True)

    if output_format == "json" and not dry_run and not preflight.blocked:
        raise click.ClickException("use --dry-run with -f json, or omit -f json to execute")

    policy_warnings = policy_trust_warnings(package_policy)
    for warning in policy_warnings:
        click.echo(f"ca9: warning: {warning}", err=True)

    executed = False
    child_exit_code = None
    exit_code = 1 if preflight.blocked else 0
    session_id = new_ledger_session_id()
    gateway_events: list[LedgerEvent] = []
    ledger = _RunLedger(audit_log_path)
    ledger.append(preflight_ledger_events(preflight, session_id=session_id, dry_run=dry_run))
    if package_policy.ignored_settings:
        ledger.append(
            [
                LedgerEvent(
                    "policy_settings_ignored",
                    {"settings": [item.to_dict() for item in package_policy.ignored_settings]},
                    session_id,
                )
            ]
        )

    if not dry_run and not preflight.blocked:
        click.echo(format_preflight(preflight), err=True)
        ledger.append([child_process_started_event(preflight, session_id=session_id)])
        child_env = child_environment(dict(os.environ), preflight)
        # Nested installs started by lifecycle scripts must go back through the shims.
        child_env.pop("CA9_SHIM_BYPASS", None)
        if should_start_npm_gateway(preflight.command.family, package_policy, preflight.feed):
            upstream_registry = (
                os.environ.get("CA9_NPM_UPSTREAM_REGISTRY")
                or primary_registry_url(preflight.command)
                or DEFAULT_NPM_REGISTRY
            )
            with NpmMetadataGateway(
                upstream_registry=upstream_registry,
                policy=package_policy,
                release_age_defaulted=release_age_defaulted,
            ) as gateway:
                completed = _run_child(
                    list(gateway_child_command(preflight.command)),
                    env=npm_gateway_child_env(
                        child_env,
                        gateway.registry_url,
                        user_config_path=gateway.user_config_path,
                        global_config_path=gateway.global_config_path,
                    ),
                )
                gateway_events = _gateway_ledger_events(gateway.to_dict(), session_id=session_id)
        elif should_start_pypi_gateway(preflight.command.family, package_policy, preflight.feed):
            upstream_base = (
                os.environ.get("CA9_PYPI_UPSTREAM_INDEX")
                or primary_registry_url(preflight.command)
                or DEFAULT_PYPI_UPSTREAM
            )
            with PyPISimpleGateway(
                upstream_base=upstream_base,
                policy=package_policy,
                release_age_defaulted=release_age_defaulted,
            ) as gateway:
                completed = _run_child(
                    list(
                        gateway_child_command(
                            preflight.command,
                            registry_url=gateway.index_url,
                        )
                    ),
                    env=pypi_gateway_child_env(child_env, gateway.index_url),
                )
                gateway_events = _gateway_ledger_events(gateway.to_dict(), session_id=session_id)
        else:
            completed = _run_child(
                list(command),
                env=child_env,
            )
        # Leaving the gateway block above already removed its temporary npm config.
        executed = completed.started
        exit_code = completed.exit_code
        if gateway_events:
            ledger.append(gateway_events)
        if executed:
            child_exit_code = exit_code
            ledger.append(
                [
                    child_process_exited_event(
                        session_id=session_id,
                        child_exit_code=child_exit_code,
                        signal_number=completed.signal_number,
                        forwarded_signals=completed.received_signal_names,
                    )
                ]
            )

    ledger.append(
        [
            session_ended_event(
                preflight,
                session_id=session_id,
                executed=executed,
                child_exit_code=child_exit_code,
            )
        ]
    )

    if output_format == "json":
        payload = preflight.to_dict(
            executed=executed,
            child_exit_code=child_exit_code,
            ledger_path=ledger.path,
        )
        if policy_warnings:
            payload["policy_warnings"] = list(policy_warnings)
        click.echo(json.dumps(payload, indent=2))
    elif dry_run or preflight.blocked:
        click.echo(format_preflight(preflight))

    sys.exit(exit_code)


# Time a child gets to exit after ca9 forwards SIGINT/SIGTERM/SIGHUP before it is killed.
CHILD_SIGNAL_GRACE_SECONDS = 5.0


class _RunLedger:
    """Append-only audit ledger writer that never aborts ``ca9 run``."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._warned = False

    def append(self, events) -> None:
        from ca9.runtime.preflight import append_ledger_events, default_ledger_path

        try:
            self.path = self.path or default_ledger_path()
            append_ledger_events(events, ledger_path=self.path)
        except (OSError, RuntimeError, ValueError) as exc:
            if not self._warned:
                target = self.path or "the default audit log"
                click.echo(
                    f"ca9: warning: cannot write audit ledger {target}: {exc}; continuing",
                    err=True,
                )
                self._warned = True


def _run_child(argv: list[str], *, env: dict[str, str]) -> _ChildProcess:
    from ca9.runtime.ci import resolve_real_executable

    child = _ChildProcess()
    # Execute the real binary directly (skipping ca9 shims) instead of exporting a bypass
    # variable that lifecycle scripts would inherit.
    executable = resolve_real_executable(argv[0], env=env)
    if executable is None:
        click.echo(
            f"ca9: cannot find the real {argv[0]} executable on PATH (ca9 shims are skipped)",
            err=True,
        )
        child.returncode = 127
        return child
    child.run([executable, *argv[1:]], env=env)
    return child


class _ChildProcess:
    """Run the package manager, forwarding SIGINT/SIGTERM/SIGHUP to it.

    The signal handler only forwards the signal and arms a timer that kills the child
    after the grace period, so gateway cleanup and the ledger writes still run once the
    child is gone.
    """

    FORWARDED_SIGNALS = ("SIGINT", "SIGTERM", "SIGHUP")

    def __init__(self, grace_seconds: float | None = None) -> None:
        self.grace_seconds = CHILD_SIGNAL_GRACE_SECONDS if grace_seconds is None else grace_seconds
        self.process: Any = None
        self.returncode: int | None = None
        self.received: list[int] = []
        self._kill_timer: Any = None
        self._previous_handlers: dict[int, Any] = {}

    def run(self, argv: list[str], *, env: dict[str, str]) -> None:
        import subprocess

        self._install_signal_handlers()
        try:
            try:
                self.process = subprocess.Popen(argv, env=env)
            except OSError as exc:
                click.echo(f"ca9: cannot execute {argv[0]}: {exc}", err=True)
                self.returncode = 126
                return
            for signum in tuple(self.received):
                # Delivered while the child was being spawned.
                self._signal_child(signum)
            while self.returncode is None:
                # Poll instead of blocking in waitpid(): a signal delivered to a gateway
                # thread does not interrupt a blocking wait, so the handler could not run.
                try:
                    self.returncode = self.process.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if self._kill_timer is not None:
                self._kill_timer.cancel()
            self._restore_signal_handlers()

    @property
    def started(self) -> bool:
        return self.process is not None

    @property
    def signal_number(self) -> int | None:
        if self.returncode is not None and self.returncode < 0:
            return -self.returncode
        return None

    @property
    def exit_code(self) -> int:
        if self.returncode is None:
            return 1
        if self.returncode < 0:
            # Shell convention: a child killed by signal N exits 128+N.
            return 128 - self.returncode
        return self.returncode

    @property
    def received_signal_names(self) -> tuple[str, ...]:
        import signal

        names: list[str] = []
        for signum in self.received:
            try:
                names.append(signal.Signals(signum).name)
            except ValueError:
                names.append(str(signum))
        return tuple(names)

    def _install_signal_handlers(self) -> None:
        import signal

        for name in self.FORWARDED_SIGNALS:
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            try:
                self._previous_handlers[signum] = signal.signal(signum, self._handle_signal)
            except (OSError, ValueError):
                # Not on the main thread; keep the default signal behaviour.
                continue

    def _restore_signal_handlers(self) -> None:
        import signal

        for signum, handler in self._previous_handlers.items():
            signal.signal(signum, handler)
        self._previous_handlers.clear()

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        self.received.append(signum)
        if self.process is not None:
            self._signal_child(signum)

    def _signal_child(self, signum: int) -> None:
        import contextlib
        import threading

        with contextlib.suppress(OSError):
            self.process.send_signal(signum)
        if self._kill_timer is None:
            self._kill_timer = threading.Timer(self.grace_seconds, self._kill_child)
            self._kill_timer.daemon = True
            self._kill_timer.start()

    def _kill_child(self) -> None:
        import contextlib

        with contextlib.suppress(OSError):
            self.process.kill()


def _gateway_ledger_events(gateway_payload: dict[str, Any], *, session_id: str):
    from ca9.runtime.preflight import LedgerEvent

    events = [LedgerEvent("gateway_used", gateway_payload, session_id)]
    for key in ("removed_versions", "removed_links", "evaluation_failures"):
        for decision in gateway_payload.get(key) or []:
            payload = {"action": "block", **decision}
            events.append(LedgerEvent("decision_emitted", payload, session_id))
    for decision in gateway_payload.get("applied_exceptions") or []:
        events.append(LedgerEvent("decision_emitted", decision, session_id))
    return events


@main.command(name="inventory")
@click.argument("path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.pass_context
def inventory_cmd(
    ctx: click.Context,
    path: Path | None,
    repo_path: Path,
    output_format: str,
    output_path: Path | None,
) -> None:
    """Show normalized package inventory."""
    from ca9.inventory import build_inventory, inventory_to_json, inventory_to_table

    if path is None:
        repo_path = _resolve_option(ctx, "repo_path", repo_path)
    else:
        repo_path = path

    inventory = build_inventory(repo_path)
    if output_format == "json":
        text = inventory_to_json(inventory)
    else:
        text = inventory_to_table(inventory)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)


@main.command(name="protect")
@click.argument(
    "path",
    required=False,
    type=click.Path(exists=True, file_okay=False, path_type=Path),
)
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json", "markdown", "sarif"]),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
@click.option(
    "--scan-workflows/--no-scan-workflows",
    default=True,
    show_default=True,
    help="Scan local CI workflows and publish jobs for risky trust boundaries.",
)
@click.option(
    "--scan-agent-configs/--no-scan-agent-configs",
    default=True,
    show_default=True,
    help="Scan committed AI agent, IDE, and MCP config files (.claude, .cursor, .vscode, .mcp.json).",
)
@click.pass_context
def protect_cmd(
    ctx: click.Context,
    path: Path | None,
    repo_path: Path,
    output_format: str,
    output_path: Path | None,
    policy_path: Path | None,
    scan_workflows: bool,
    scan_agent_configs: bool,
) -> None:
    """Report repository supply-chain, CI publish-job, and AI agent trust posture."""
    from ca9.package_feed import FeedError
    from ca9.package_policy import load_effective_package_policy, validate_package_policy
    from ca9.protect import (
        build_protect_report,
        protect_report_to_json,
        protect_report_to_markdown,
        protect_report_to_sarif,
        protect_report_to_table,
    )

    if path is None:
        repo_path = _resolve_option(ctx, "repo_path", repo_path)
    else:
        repo_path = path

    try:
        package_policy = (
            validate_package_policy(policy_path)
            if policy_path is not None
            else load_effective_package_policy(cwd=repo_path)
        )
        report = build_protect_report(
            repo_path,
            package_policy,
            scan_workflows=scan_workflows,
            scan_agent_configs=scan_agent_configs,
        )
    except (FeedError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None

    renderers = {
        "json": protect_report_to_json,
        "markdown": protect_report_to_markdown,
        "sarif": protect_report_to_sarif,
        "table": protect_report_to_table,
    }
    text = renderers[output_format](report)
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)
    sys.exit(report.exit_code)


@main.command(name="vet")
@click.argument("path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package policy TOML.",
)
@click.option(
    "--trusted-index",
    "trusted_indexes",
    multiple=True,
    help="Trusted package index URL. Can be repeated. Defaults to PyPI and npmjs.",
)
@click.option(
    "--private-index",
    "private_indexes",
    multiple=True,
    help="Private package index URL for internal package names. Can be repeated.",
)
@click.option(
    "--internal-package",
    "internal_package_patterns",
    multiple=True,
    help="Internal package name or glob pattern, e.g. acme-*.",
)
@click.option(
    "--malware-query",
    is_flag=True,
    default=False,
    help="Query OSV for known malicious package advisories.",
)
@click.option(
    "--scan-publisher-changes",
    is_flag=True,
    default=False,
    help="Query public npm metadata for publisher changes after release dormancy and "
    "provenance regressions.",
)
@click.option(
    "--scan-artifacts",
    is_flag=True,
    default=False,
    help="Download/unpack package artifacts and run static malicious-package heuristics.",
)
@click.option(
    "--pnpm-registry",
    help="Trusted HTTPS registry to look up pnpm artifacts with a hash and no archive URL.",
)
@click.option(
    "--max-pnpm-resolutions",
    type=click.IntRange(min=0),
    default=100,
    show_default=True,
    help="Maximum distinct pnpm artifact pins to look up from --pnpm-registry.",
)
@click.option(
    "--scan-workflows",
    is_flag=True,
    default=False,
    help="Scan GitHub Actions workflows for risky token, OIDC, and trust-boundary patterns.",
)
@click.option(
    "--allow-unhashed-downloads",
    is_flag=True,
    default=False,
    help="Allow artifact scanning when the lockfile has no artifact hash.",
)
@click.option(
    "--max-artifact-mb",
    type=int,
    default=100,
    show_default=True,
    help="Maximum artifact download size for --scan-artifacts.",
)
@click.option(
    "--max-artifact-entries",
    type=click.IntRange(1, 20_000),
    default=DEFAULT_MAX_EXTRACTED_FILES,
    show_default=True,
    help="Maximum entries, including directories, to unpack per artifact.",
)
@click.option(
    "--local-artifact-root",
    "local_artifact_roots",
    multiple=True,
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Extra directory whose local lockfile artifacts --scan-artifacts may read. Can be "
    "repeated. Local artifacts inside the vetted repository are always readable; paths outside "
    "it and these roots are not read.",
)
@click.option(
    "--deny-license",
    "denied_licenses",
    multiple=True,
    help="License identifier to block when found in artifact metadata. Can be repeated.",
)
@click.option(
    "--require-known-license",
    is_flag=True,
    default=False,
    help="Warn when scanned artifact metadata does not declare a known license.",
)
@click.option(
    "--offline",
    is_flag=True,
    default=False,
    help="Use cached OSV data, skip pnpm registry lookups, and disable publisher scans.",
)
@click.option(
    "--refresh-cache",
    is_flag=True,
    default=False,
    help="Clear OSV cache before --malware-query.",
)
@click.option(
    "--max-osv-workers",
    type=int,
    default=8,
    help="Max concurrent OSV detail fetches.",
)
@click.pass_context
def vet_cmd(
    ctx: click.Context,
    path: Path | None,
    repo_path: Path,
    output_format: str,
    output_path: Path | None,
    policy_path: Path | None,
    trusted_indexes: tuple[str, ...],
    private_indexes: tuple[str, ...],
    internal_package_patterns: tuple[str, ...],
    malware_query: bool,
    scan_publisher_changes: bool,
    scan_artifacts: bool,
    pnpm_registry: str | None,
    max_pnpm_resolutions: int,
    scan_workflows: bool,
    allow_unhashed_downloads: bool,
    max_artifact_mb: int,
    max_artifact_entries: int,
    local_artifact_roots: tuple[Path, ...],
    denied_licenses: tuple[str, ...],
    require_known_license: bool,
    offline: bool,
    refresh_cache: bool,
    max_osv_workers: int,
) -> None:
    """Run package supply-chain risk checks."""
    from ca9.analyzers.supply_chain import DEFAULT_TRUSTED_INDEXES, SupplyChainPolicy
    from ca9.inventory import build_inventory
    from ca9.supply_chain import (
        build_supply_chain_report,
        supply_chain_report_to_json,
        supply_chain_report_to_table,
    )

    if path is None:
        repo_path = _resolve_option(ctx, "repo_path", repo_path)
    else:
        repo_path = path

    from ca9.package_policy import (
        load_effective_package_policy,
        policy_trust_warnings,
        validate_package_policy,
    )

    policy_warnings: list[str] = []
    try:
        if policy_path is not None:
            package_policy = validate_package_policy(policy_path)
        else:
            package_policy = load_effective_package_policy(cwd=repo_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    policy_warnings.extend(policy_trust_warnings(package_policy))

    inventory = build_inventory(repo_path)
    if offline and scan_publisher_changes:
        raise click.ClickException(
            "--scan-publisher-changes requires npm registry access; remove --offline"
        )

    publisher_findings = []
    publisher_warnings = []
    if scan_publisher_changes:
        from ca9.npm_publisher import scan_npm_publisher_changes

        publisher_findings, publisher_warnings = scan_npm_publisher_changes(inventory.packages)

    policy_findings = []
    feed_warnings = []
    if package_policy.package_age.enabled:
        from ca9.package_feed import FeedError, package_age_findings

        try:
            policy_findings, feed_warnings = package_age_findings(
                inventory.packages,
                package_policy,
                network=not offline,
            )
        except FeedError as exc:
            raise click.ClickException(str(exc)) from None
    if package_policy.malware.enabled:
        from ca9.package_feed import (
            FeedError,
            package_malware_findings,
            package_suspicious_findings,
        )

        try:
            malware_findings, malware_feed_warnings = package_malware_findings(
                inventory.packages,
                package_policy,
            )
            policy_findings.extend(malware_findings)
            feed_warnings.extend(malware_feed_warnings)
            suspicious_findings, suspicious_warnings = package_suspicious_findings(
                inventory.packages,
                package_policy,
            )
            policy_findings.extend(suspicious_findings)
            feed_warnings.extend(suspicious_warnings)
        except FeedError as exc:
            raise click.ClickException(str(exc)) from None

    malware_advisories = []
    if malware_query and package_policy is not None and not package_policy.malware.enabled:
        policy_warnings.append("policy: malware queries are disabled by package policy")
        malware_query = False
    if malware_query:
        from ca9.scanner import query_osv_batch

        malware_advisories = []
        packages_by_ecosystem: dict[str, list[tuple[str, str]]] = {}
        for package in inventory.packages:
            ecosystem = package.ecosystem.lower()
            if (
                package.metadata.get("local_workspace")
                or ecosystem not in {"pypi", "npm"}
                or not package.version
            ):
                continue
            packages_by_ecosystem.setdefault(ecosystem, []).append((package.name, package.version))

        should_refresh_cache = refresh_cache
        for ecosystem, packages in sorted(packages_by_ecosystem.items()):
            try:
                malware_advisories.extend(
                    query_osv_batch(
                        packages,
                        offline=offline,
                        refresh_cache=should_refresh_cache,
                        max_workers=max_osv_workers,
                        ecosystem=ecosystem,
                    )
                )
                should_refresh_cache = False
            except (ConnectionError, ValueError) as e:
                raise click.ClickException(str(e)) from None

    artifact_findings = []
    artifact_warnings = [*policy_warnings, *feed_warnings, *publisher_warnings]
    artifact_scans = 0
    skipped_artifacts = 0
    artifact_coverage: dict[str, dict[str, Any]] = {}
    workflow_findings = []
    artifact_scan_requested = scan_artifacts or bool(denied_licenses) or require_known_license
    if artifact_scan_requested:
        from ca9.analyzers.license_policy import LicensePolicy, analyze_license_policy
        from ca9.analyzers.package_code import analyze_package_snapshots
        from ca9.artifacts.fetch import ArtifactScanConfig, collect_artifact_snapshots

        # Lockfile URLs are untrusted input: fetch only from known or configured indexes,
        # and read local artifacts only inside the repository or roots the operator names.
        artifact_result = collect_artifact_snapshots(
            inventory,
            ArtifactScanConfig(
                allow_unhashed_downloads=allow_unhashed_downloads,
                max_artifact_bytes=max_artifact_mb * 1024 * 1024,
                max_extracted_files=max_artifact_entries,
                allowed_local_roots=(
                    Path(repo_path).resolve(),
                    *(root.resolve() for root in local_artifact_roots),
                ),
                trusted_indexes=(*trusted_indexes, *package_policy.registries.allow),
                denied_indexes=package_policy.registries.deny,
                private_indexes=private_indexes,
                resolve_pypi_artifacts=True,
                internal_package_patterns=internal_package_patterns,
                pnpm_registry=pnpm_registry,
                max_pnpm_resolutions=max_pnpm_resolutions,
                pnpm_resolution_offline=offline,
            ),
        )
        artifact_findings = [*artifact_result.findings]
        if scan_artifacts:
            artifact_findings.extend(analyze_package_snapshots(artifact_result.snapshots))
        license_policy = LicensePolicy(
            denied_licenses=denied_licenses,
            require_known_license=require_known_license,
        )
        artifact_findings.extend(analyze_license_policy(artifact_result.snapshots, license_policy))
        artifact_warnings = [
            *policy_warnings,
            *feed_warnings,
            *publisher_warnings,
            *artifact_result.warnings,
        ]
        artifact_scans = artifact_result.scanned_artifacts
        skipped_artifacts = artifact_result.skipped_artifacts
        if artifact_result.pnpm_artifacts:
            artifact_coverage["pnpm"] = artifact_result.pnpm_artifacts

    if scan_workflows:
        from ca9.analyzers.github_actions import analyze_github_actions_workflows

        workflow_findings = analyze_github_actions_workflows(repo_path)

    policy = SupplyChainPolicy(
        trusted_indexes=trusted_indexes
        or (package_policy.registries.allow if package_policy else DEFAULT_TRUSTED_INDEXES),
        denied_indexes=package_policy.registries.deny if package_policy else (),
        private_indexes=private_indexes,
        internal_package_patterns=internal_package_patterns,
        mode=package_policy.mode.default if package_policy else "block",
        block_untrusted_direct=package_policy.registries.custom_requires_approval
        if package_policy
        else True,
        exceptions=package_policy.exceptions if package_policy else (),
    )
    report = build_supply_chain_report(
        inventory,
        policy=policy,
        malware_advisories=malware_advisories,
        extra_findings=[
            *policy_findings,
            *publisher_findings,
            *artifact_findings,
            *workflow_findings,
        ],
        extra_warnings=artifact_warnings,
        artifact_scans=artifact_scans,
        skipped_artifacts=skipped_artifacts,
        artifact_coverage=artifact_coverage,
    )

    if output_format == "json":
        text = supply_chain_report_to_json(report)
    else:
        text = supply_chain_report_to_table(report)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)

    sys.exit(report.exit_code)


@main.group(name="scripts")
def scripts_group() -> None:
    """Audit dependency install scripts."""


@scripts_group.command(name="audit")
@click.argument(
    "path",
    required=False,
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    metavar="[DIRECTORY]",
)
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.option(
    "--emit",
    "emit",
    type=click.Choice(["report", "commands"]),
    default="report",
    help="Emit the audit report or npm approve-scripts/deny-scripts command lines.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to ca9 package, registry, and malware policy TOML.",
)
@click.option(
    "--allow-unhashed-downloads",
    is_flag=True,
    default=False,
    help="Allow artifact downloads when the lockfile has no artifact hash.",
)
@click.option(
    "--max-artifact-mb",
    type=click.IntRange(min=1),
    default=100,
    show_default=True,
    help="Maximum artifact download size for script resolution.",
)
@click.option(
    "--offline",
    is_flag=True,
    default=False,
    help="Do not download artifacts; unverified packages remain review findings.",
)
@click.pass_context
def scripts_audit_cmd(
    ctx: click.Context,
    path: Path | None,
    repo_path: Path,
    output_format: str,
    emit: str,
    output_path: Path | None,
    policy_path: Path | None,
    allow_unhashed_downloads: bool,
    max_artifact_mb: int,
    offline: bool,
) -> None:
    """Audit dependency install scripts and classify npm allowlist candidates."""
    from ca9.artifacts.fetch import ArtifactScanConfig
    from ca9.package_policy import load_effective_package_policy, validate_package_policy
    from ca9.scripts_audit import (
        ScriptsAuditError,
        build_scripts_audit_report,
        scripts_audit_report_to_commands,
        scripts_audit_report_to_json,
        scripts_audit_report_to_table,
    )

    if path is None:
        repo_path = _resolve_option(ctx, "repo_path", repo_path)
    else:
        repo_path = path

    if emit == "commands" and output_format != "table":
        raise click.UsageError("--emit commands cannot be combined with --format json")

    try:
        if policy_path is not None:
            package_policy = validate_package_policy(policy_path)
        else:
            package_policy = load_effective_package_policy(cwd=repo_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None

    try:
        report = build_scripts_audit_report(
            repo_path,
            package_policy=package_policy,
            artifact_config=ArtifactScanConfig(
                allow_unhashed_downloads=allow_unhashed_downloads,
                max_artifact_bytes=max_artifact_mb * 1024 * 1024,
                # Repository policy cannot widen registries.allow, so these hosts come
                # from trusted policy and may include internal registries.
                trusted_indexes=package_policy.registries.allow,
                private_indexes=_custom_registry_hosts(package_policy.registries.allow),
            ),
            fetch_artifacts=not offline,
        )
    except ScriptsAuditError as exc:
        raise click.ClickException(str(exc)) from None

    if emit == "commands":
        text = scripts_audit_report_to_commands(report)
    elif output_format == "json":
        text = scripts_audit_report_to_json(report)
    else:
        text = scripts_audit_report_to_table(report)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)

    sys.exit(report.exit_code)


@main.command(name="ingest-sarif")
@click.argument("sarif_input", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["table", "json"]),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
def ingest_sarif_cmd(
    sarif_input: Path,
    repo_path: Path,
    output_format: str,
    output_path: Path | None,
) -> None:
    """Normalize SARIF static-analysis output into ca9 evidence findings."""
    from ca9.ingest.sarif import (
        evidence_report_to_json,
        evidence_report_to_table,
        load_sarif_report,
    )

    try:
        report = load_sarif_report(sarif_input, repo_path=repo_path)
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON in {sarif_input}: {e}") from None
    except (OSError, ValueError) as e:
        raise click.ClickException(str(e)) from None

    if output_format == "json":
        text = evidence_report_to_json(report)
    else:
        text = evidence_report_to_table(report)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)


@main.command()
@click.argument("sca_report", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-c",
    "--coverage",
    "coverage_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to coverage.json for dynamic analysis.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(
        ["table", "json", "sarif", "vex", "remediation", "action-plan", "markdown", "html"]
    ),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "-v", "--verbose", is_flag=True, default=False, help="Show reasoning trace for each verdict."
)
@click.option(
    "--auto-coverage",
    is_flag=True,
    default=False,
    help=(
        "Discover coverage.json in the repo, or run the repo's pytest suite to generate it. "
        "Executes repository code; off by default."
    ),
)
@click.option(
    "--no-auto-coverage",
    is_flag=True,
    default=False,
    help="Deprecated no-op: automatic coverage is off unless --auto-coverage is given.",
)
@click.option(
    "--show-confidence",
    is_flag=True,
    default=False,
    help="Show confidence score in table output.",
)
@click.option(
    "--show-evidence-source",
    is_flag=True,
    default=False,
    help="Show evidence source in table output.",
)
@click.option(
    "--proof-standard",
    type=click.Choice(["strict", "balanced"]),
    default="strict",
    help="Proof policy for suppressions.",
)
@click.option(
    "--capabilities",
    is_flag=True,
    default=False,
    help="Scan for AI capabilities and attach blast radius to reachable CVEs.",
)
@click.option(
    "--runtime-context",
    "runtime_ctx_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Runtime context JSON for deployment-aware severity adjustment.",
)
@click.option(
    "--trace-paths",
    is_flag=True,
    default=False,
    help="Trace exploit paths from entry points to vulnerable call sites.",
)
@click.option(
    "--threat-intel",
    "threat_intel",
    is_flag=True,
    default=False,
    help="Enrich with EPSS scores and CISA KEV data.",
)
@click.option(
    "--otel-traces",
    "otel_traces_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="OTLP JSON export for production runtime evidence.",
)
@click.option(
    "--accepted-risks",
    "accepted_risks_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Accepted-risk TOML/JSON file for findings that should not affect gates.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Previous ca9 JSON report for new-only gating.",
)
@click.option(
    "--new-only",
    is_flag=True,
    default=False,
    help="Gate on new findings and findings that have become reachable.",
)
@click.pass_context
def check(
    ctx: click.Context,
    sca_report: Path,
    repo_path: Path,
    coverage_path: Path | None,
    output_format: str,
    output_path: Path | None,
    verbose: bool,
    auto_coverage: bool,
    no_auto_coverage: bool,
    show_confidence: bool,
    show_evidence_source: bool,
    proof_standard: str,
    capabilities: bool,
    runtime_ctx_path: Path | None,
    trace_paths: bool,
    threat_intel: bool,
    otel_traces_path: Path | None,
    accepted_risks_path: Path | None,
    baseline_path: Path | None,
    new_only: bool,
) -> None:
    """Analyze an SCA report for reachability."""
    repo_path = _resolve_option(ctx, "repo_path", repo_path)
    coverage_path = _resolve_option(ctx, "coverage_path", coverage_path)
    output_format = _resolve_option(ctx, "output_format", output_format)
    output_path = _resolve_option(ctx, "output_path", output_path)
    verbose = _resolve_option(ctx, "verbose", verbose)
    auto_coverage = _resolve_option(ctx, "auto_coverage", auto_coverage)
    no_auto_coverage = _resolve_option(ctx, "no_auto_coverage", no_auto_coverage)
    proof_standard = _resolve_option(ctx, "proof_standard", proof_standard)
    accepted_risks_path = _resolve_option(ctx, "accepted_risks_path", accepted_risks_path)
    baseline_path = _resolve_option(ctx, "baseline_path", baseline_path)
    new_only = _resolve_option(ctx, "new_only", new_only)

    # Generating coverage runs the repo's tests, so it happens only on request.
    coverage_path = resolve_coverage(
        coverage_path,
        repo_path,
        auto_generate=bool(auto_coverage) and not no_auto_coverage,
    )

    try:
        data = json.loads(sca_report.read_text())
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON in {sca_report}: {e}") from None
    except OSError as e:
        raise click.ClickException(f"Cannot read {sca_report}: {e}") from None

    try:
        parser = detect_parser(sca_report)
    except ValueError as e:
        raise click.ClickException(str(e)) from None

    vulnerabilities = parser.parse(data)

    source_name = getattr(parser, "source_name", None)

    if not vulnerabilities:
        if output_format == "table":
            message = "No vulnerabilities found in the report.\n"
            if output_path:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(message)
            else:
                click.echo(message, nl=False)
        else:
            empty_report = Report(
                results=[],
                repo_path=str(repo_path),
                coverage_path=str(coverage_path) if coverage_path else None,
                proof_standard=proof_standard,
                input_source=source_name,
            )
            _output_report(
                empty_report,
                output_format,
                output_path,
                verbose=verbose,
                show_confidence=show_confidence,
                show_evidence_source=show_evidence_source,
            )
        return

    report = analyze(
        vulnerabilities,
        repo_path,
        coverage_path,
        proof_standard=proof_standard,
        scan_capabilities=capabilities,
        trace_exploit_paths=trace_paths,
        threat_intel=threat_intel,
        otel_traces_path=otel_traces_path,
    )
    report.input_source = source_name

    if runtime_ctx_path:
        from ca9.runtime_context import apply_runtime_context, load_runtime_context

        runtime_ctx = load_runtime_context(runtime_ctx_path)
        report = apply_runtime_context(report, runtime_ctx)

    report = apply_policy(
        report,
        accepted_risks_path=accepted_risks_path,
        baseline_path=baseline_path,
        new_only=new_only,
    )

    _output_report(
        report,
        output_format,
        output_path,
        verbose=verbose,
        show_confidence=show_confidence,
        show_evidence_source=show_evidence_source,
    )
    sys.exit(report.exit_code)


@main.command()
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-c",
    "--coverage",
    "coverage_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to coverage.json for dynamic analysis.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(
        ["table", "json", "sarif", "vex", "remediation", "action-plan", "markdown", "html"]
    ),
    default="table",
    help="Output format.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "-v", "--verbose", is_flag=True, default=False, help="Show reasoning trace for each verdict."
)
@click.option(
    "--auto-coverage",
    is_flag=True,
    default=False,
    help=(
        "Discover coverage.json in the repo, or run the repo's pytest suite to generate it. "
        "Executes repository code; off by default."
    ),
)
@click.option(
    "--no-auto-coverage",
    is_flag=True,
    default=False,
    help="Deprecated no-op: automatic coverage is off unless --auto-coverage is given.",
)
@click.option(
    "--offline",
    is_flag=True,
    default=False,
    help="Use only cached OSV data, do not make network requests.",
)
@click.option(
    "--refresh-cache",
    is_flag=True,
    default=False,
    help="Clear OSV cache before fetching.",
)
@click.option(
    "--allow-env-fallback",
    is_flag=True,
    default=False,
    help="Use the current Python environment when repo dependency versions cannot be resolved.",
)
@click.option(
    "--max-osv-workers",
    type=int,
    default=8,
    help="Max concurrent OSV detail fetches.",
)
@click.option(
    "--show-confidence",
    is_flag=True,
    default=False,
    help="Show confidence score in table output.",
)
@click.option(
    "--show-evidence-source",
    is_flag=True,
    default=False,
    help="Show evidence source in table output.",
)
@click.option(
    "--proof-standard",
    type=click.Choice(["strict", "balanced"]),
    default="strict",
    help="Proof policy for suppressions.",
)
@click.option(
    "--capabilities",
    is_flag=True,
    default=False,
    help="Scan for AI capabilities and attach blast radius to reachable CVEs.",
)
@click.option(
    "--runtime-context",
    "runtime_ctx_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Runtime context JSON for deployment-aware severity adjustment.",
)
@click.option(
    "--trace-paths",
    is_flag=True,
    default=False,
    help="Trace exploit paths from entry points to vulnerable call sites.",
)
@click.option(
    "--threat-intel",
    "threat_intel",
    is_flag=True,
    default=False,
    help="Enrich with EPSS scores and CISA KEV data.",
)
@click.option(
    "--otel-traces",
    "otel_traces_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="OTLP JSON export for production runtime evidence.",
)
@click.option(
    "--accepted-risks",
    "accepted_risks_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Accepted-risk TOML/JSON file for findings that should not affect gates.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Previous ca9 JSON report for new-only gating.",
)
@click.option(
    "--new-only",
    is_flag=True,
    default=False,
    help="Gate on new findings and findings that have become reachable.",
)
@click.pass_context
def scan(
    ctx: click.Context,
    repo_path: Path,
    coverage_path: Path | None,
    output_format: str,
    output_path: Path | None,
    verbose: bool,
    auto_coverage: bool,
    no_auto_coverage: bool,
    offline: bool,
    refresh_cache: bool,
    allow_env_fallback: bool,
    max_osv_workers: int,
    show_confidence: bool,
    show_evidence_source: bool,
    proof_standard: str,
    capabilities: bool,
    runtime_ctx_path: Path | None,
    trace_paths: bool,
    threat_intel: bool,
    otel_traces_path: Path | None,
    accepted_risks_path: Path | None,
    baseline_path: Path | None,
    new_only: bool,
) -> None:
    """Scan repository dependency versions via OSV.dev."""
    from ca9.scanner import scan_repository

    repo_path = _resolve_option(ctx, "repo_path", repo_path)
    coverage_path = _resolve_option(ctx, "coverage_path", coverage_path)
    output_format = _resolve_option(ctx, "output_format", output_format)
    output_path = _resolve_option(ctx, "output_path", output_path)
    verbose = _resolve_option(ctx, "verbose", verbose)
    auto_coverage = _resolve_option(ctx, "auto_coverage", auto_coverage)
    no_auto_coverage = _resolve_option(ctx, "no_auto_coverage", no_auto_coverage)
    proof_standard = _resolve_option(ctx, "proof_standard", proof_standard)
    accepted_risks_path = _resolve_option(ctx, "accepted_risks_path", accepted_risks_path)
    baseline_path = _resolve_option(ctx, "baseline_path", baseline_path)
    new_only = _resolve_option(ctx, "new_only", new_only)

    # Generating coverage runs the repo's tests, so it happens only on request.
    coverage_path = resolve_coverage(
        coverage_path,
        repo_path,
        auto_generate=bool(auto_coverage) and not no_auto_coverage,
    )

    click.echo("Scanning repo dependency inventory...", err=True)
    try:
        vulnerabilities, inventory = scan_repository(
            repo_path,
            offline=offline,
            refresh_cache=refresh_cache,
            max_workers=max_osv_workers,
            allow_environment_fallback=allow_env_fallback,
        )
    except (ConnectionError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None

    coverage = inventory.coverage()
    if vulnerabilities:
        click.echo(
            f"Found {len(vulnerabilities)} known vulnerabilities. Analyzing reachability...",
            err=True,
        )
        report = analyze(
            vulnerabilities,
            repo_path,
            coverage_path,
            proof_standard=proof_standard,
            scan_capabilities=capabilities,
            trace_exploit_paths=trace_paths,
            threat_intel=threat_intel,
            otel_traces_path=otel_traces_path,
        )
        if runtime_ctx_path:
            from ca9.runtime_context import apply_runtime_context, load_runtime_context

            runtime_ctx = load_runtime_context(runtime_ctx_path)
            report = apply_runtime_context(report, runtime_ctx)

        report = apply_policy(
            report,
            accepted_risks_path=accepted_risks_path,
            baseline_path=baseline_path,
            new_only=new_only,
        )
    else:
        report = Report(results=[], repo_path=str(repo_path), proof_standard=proof_standard)
        if coverage.complete:
            click.echo("No known vulnerabilities found in scanned packages.", err=True)

    report.input_source = "osv"
    report.scan_coverage = coverage
    scan_warnings = list(inventory.warnings)
    if not coverage.complete:
        scan_warnings = ["Incomplete dependency scan. " + " ".join(scan_warnings)]
    report.warnings = scan_warnings + report.warnings
    # Human-readable reports already display these warnings.
    if output_path or output_format not in ("table", "markdown", "html"):
        for warning in scan_warnings:
            click.echo(f"ca9: {warning}", err=True)

    _output_report(
        report,
        output_format,
        output_path,
        verbose=verbose,
        show_confidence=show_confidence,
        show_evidence_source=show_evidence_source,
    )
    sys.exit(report.exit_code)


@main.command(name="capabilities")
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["json", "summary"]),
    default="summary",
    help="Output format.",
)
def capabilities_cmd(repo_path: Path, output_path: Path | None, output_format: str) -> None:
    """Scan repository for AI capabilities (MCP servers, LLM providers, agent tools, etc.)."""
    from ca9.capabilities.scanner import scan_repository

    aibom = scan_repository(repo_path, quiet=(output_format == "json"))

    if output_format == "json":
        bom_hash = aibom.calculate_hash()
        from ca9.capabilities.models import Property

        aibom.metadata.properties.append(Property(name="ca9.bom.hash", value=bom_hash))
        text = aibom.to_json()
    else:
        lines = [f"ca9 AI-BOM for {repo_path}"]
        lines.append(f"Components: {len(aibom.components)}")
        cap_count = 0
        for svc in aibom.services:
            cap_count += len(svc.properties)
        lines.append(f"Capabilities: {cap_count}")
        lines.append("")
        for comp in aibom.components:
            kind = comp.get_property("ca9.ai.asset.kind") or comp.type
            if kind == "repo":
                continue
            lines.append(f"  [{kind}] {comp.name}")
        if cap_count:
            lines.append("")
            lines.append("Capabilities:")
            for svc in aibom.services:
                for prop in svc.properties:
                    if prop.name == "ca9.capability.record":
                        import json as _json

                        try:
                            data = _json.loads(prop.value)
                            lines.append(
                                f"  {data['cap']}  scope={data['scope']}  asset={data['asset']}"
                            )
                        except Exception:
                            lines.append(f"  {prop.value}")
        text = "\n".join(lines)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        click.echo(f"Written to {output_path}", err=True)
    else:
        click.echo(text)


@main.command(name="cap-diff")
@click.option(
    "--base",
    "base_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Base AI-BOM JSON.",
)
@click.option(
    "--head",
    "head_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Head AI-BOM JSON.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write diff JSON to file.",
)
@click.option(
    "--md",
    "md_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write markdown diff to file.",
)
def cap_diff_cmd(
    base_path: Path, head_path: Path, output_path: Path | None, md_path: Path | None
) -> None:
    """Compute capability diff between two AI-BOM scans."""
    from ca9.capabilities.diff import compute_diff
    from ca9.capabilities.emit import emit_markdown_diff

    base_bom = json.loads(base_path.read_text())
    head_bom = json.loads(head_path.read_text())

    diff = compute_diff(base_bom, head_bom)

    text = diff.to_json()
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        click.echo(f"Diff written to {output_path}", err=True)
    else:
        click.echo(text)

    if md_path:
        md_text = emit_markdown_diff(diff)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md_text)
        click.echo(f"Markdown diff written to {md_path}", err=True)

    click.echo(f"Risk: {diff.risk.level.upper()}", err=True)
    click.echo(
        f"Assets added: {len(diff.assets_added)}, removed: {len(diff.assets_removed)}, changed: {len(diff.assets_changed)}",
        err=True,
    )
    click.echo(
        f"Capabilities added: {len(diff.capabilities_added)}, removed: {len(diff.capabilities_removed)}, widened: {len(diff.capabilities_widened)}",
        err=True,
    )


@main.command(name="cap-gate")
@click.option(
    "--diff",
    "diff_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Capability diff JSON.",
)
@click.option(
    "--policy", "policy_path", type=click.Path(exists=True), required=True, help="Policy YAML file."
)
def cap_gate_cmd(diff_path: Path, policy_path: str) -> None:
    """Evaluate capability diff against a policy file."""
    from ca9.capabilities.policy import evaluate_policy

    diff_data = json.loads(diff_path.read_text())
    result = evaluate_policy(diff_data, policy_path)

    if result.get("error"):
        raise click.ClickException(result["error"])

    for rule in result.get("triggered_rules", []):
        if rule["action"] == "block" or (
            rule["action"] == "require_approval" and not rule.get("approved")
        ):
            symbol = "FAIL"
        elif rule["action"] == "require_approval" and rule.get("approved"):
            symbol = "APPROVED"
        else:
            symbol = "WARN"
        click.echo(f"  [{symbol}] {rule['id']}: {rule['message']}", err=True)

    decision = result["decision"]
    if decision == "block":
        click.echo("Decision: BLOCKED", err=True)
        sys.exit(2)
    elif decision == "warn":
        click.echo("Decision: WARN (passed with warnings)", err=True)
    else:
        click.echo("Decision: PASSED", err=True)


@main.command(name="vex-diff")
@click.option(
    "--base",
    "base_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Base VEX document.",
)
@click.option(
    "--head",
    "head_path",
    type=click.Path(exists=True, path_type=Path),
    required=True,
    help="Head VEX document.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Output file.",
)
def vex_diff_cmd(base_path: Path, head_path: Path, output_path: Path | None) -> None:
    """Compare two VEX documents and show what changed (continuous VEX)."""
    from ca9.vex_diff import compute_vex_diff, write_vex_diff

    base_vex = json.loads(base_path.read_text())
    head_vex = json.loads(head_path.read_text())

    diff = compute_vex_diff(base_vex, head_vex)
    text = write_vex_diff(diff)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
    else:
        click.echo(text)

    click.echo(
        f"Became affected: {len(diff.became_affected)}, "
        f"became safe: {len(diff.became_safe)}, "
        f"new: {len(diff.new_vulns)}, "
        f"unchanged: {diff.unchanged_count}",
        err=True,
    )

    if diff.has_regressions:
        click.echo(
            f"WARNING: {len(diff.became_affected) + len(diff.new_vulns)} "
            f"vulnerabilities require attention",
            err=True,
        )
        sys.exit(1)


@main.command(name="action-plan")
@click.argument("sca_report", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-c",
    "--coverage",
    "coverage_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to coverage.json.",
)
@click.option(
    "--proof-standard",
    type=click.Choice(["strict", "balanced"]),
    default="strict",
    help="Proof policy.",
)
@click.option(
    "--capabilities",
    is_flag=True,
    default=False,
    help="Include capability scanning for blast radius.",
)
@click.option(
    "--runtime-context",
    "runtime_ctx_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Runtime context JSON (auth, network isolation, etc.).",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write action plan to file.",
)
@click.option(
    "--accepted-risks",
    "accepted_risks_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Accepted-risk TOML/JSON file for findings that should not affect gates.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Previous ca9 JSON report for new-only gating.",
)
@click.option(
    "--new-only",
    is_flag=True,
    default=False,
    help="Gate on new findings and findings that have become reachable.",
)
def action_plan_cmd(
    sca_report: Path,
    repo_path: Path,
    coverage_path: Path | None,
    proof_standard: str,
    capabilities: bool,
    runtime_ctx_path: Path | None,
    output_path: Path | None,
    accepted_risks_path: Path | None,
    baseline_path: Path | None,
    new_only: bool,
) -> None:
    """Generate a machine-readable action plan for CI/CD (block, PR, revoke, notify)."""
    from ca9.action_plan import generate_action_plan, write_action_plan

    coverage_path = resolve_coverage(coverage_path, repo_path, auto_generate=False)

    try:
        data = json.loads(sca_report.read_text())
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON: {e}") from None

    try:
        parser = detect_parser(sca_report)
    except ValueError as e:
        raise click.ClickException(str(e)) from None

    vulnerabilities = parser.parse(data)
    if not vulnerabilities:
        click.echo(json.dumps({"decision": "pass", "actions": [], "summary": "No vulnerabilities"}))
        return

    report = analyze(
        vulnerabilities,
        repo_path,
        coverage_path,
        proof_standard=proof_standard,
        scan_capabilities=capabilities,
    )

    if runtime_ctx_path:
        from ca9.runtime_context import apply_runtime_context, load_runtime_context

        runtime_ctx = load_runtime_context(runtime_ctx_path)
        report = apply_runtime_context(report, runtime_ctx)

    report = apply_policy(
        report,
        accepted_risks_path=accepted_risks_path,
        baseline_path=baseline_path,
        new_only=new_only,
    )

    plan = generate_action_plan(report)
    text = write_action_plan(plan)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        click.echo(f"Action plan written to {output_path}", err=True)
    else:
        click.echo(text)

    click.echo(f"Decision: {plan.decision.upper()} | Actions: {len(plan.actions)}", err=True)
    sys.exit(plan.exit_code)


@main.command(name="trace")
@click.argument("sca_report", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-c",
    "--coverage",
    "coverage_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to coverage.json.",
)
@click.option("--vuln-id", default=None, help="Filter to a specific CVE ID.")
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file.",
)
def trace_cmd(
    sca_report: Path,
    repo_path: Path,
    coverage_path: Path | None,
    vuln_id: str | None,
    output_path: Path | None,
) -> None:
    """Trace exploit paths from entry points to vulnerable API call sites."""
    coverage_path = resolve_coverage(coverage_path, repo_path, auto_generate=False)

    try:
        data = json.loads(sca_report.read_text())
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON: {e}") from None

    try:
        parser = detect_parser(sca_report)
    except ValueError as e:
        raise click.ClickException(str(e)) from None

    vulnerabilities = parser.parse(data)
    if not vulnerabilities:
        click.echo("No vulnerabilities found.")
        return

    report = analyze(
        vulnerabilities,
        repo_path,
        coverage_path,
        proof_standard="balanced",
        trace_exploit_paths=True,
    )

    results = report.results
    if vuln_id:
        results = [r for r in results if r.vulnerability.id == vuln_id]

    output_data = []
    for r in results:
        if not r.exploit_paths:
            continue
        entry = {
            "vuln_id": r.vulnerability.id,
            "package": r.vulnerability.package_name,
            "paths": [
                {
                    "entry": f"{p.entry_point.file_path}:{p.entry_point.line} ({p.entry_point.function_name})",
                    "chain": [f"{s.file_path}:{s.line} ({s.function_name})" for s in p.steps],
                    "vulnerable_call": f"{p.vulnerable_call.file_path}:{p.vulnerable_call.line} ({p.vulnerable_target})",
                    "confidence": p.confidence,
                }
                for p in r.exploit_paths
            ],
        }
        output_data.append(entry)

    text = json.dumps(output_data, indent=2)
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        click.echo(f"Trace written to {output_path}", err=True)
    else:
        click.echo(text)

    total_paths = sum(len(e["paths"]) for e in output_data)
    click.echo(
        f"Found {total_paths} exploit path(s) across {len(output_data)} vulnerability(ies)",
        err=True,
    )


@main.command(name="enrich-sbom")
@click.argument("sbom_input", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-r",
    "--repo",
    "repo_path",
    type=click.Path(exists=True, path_type=Path),
    default=".",
    help="Path to the project repository.",
)
@click.option(
    "-c",
    "--coverage",
    "coverage_path",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to coverage.json.",
)
@click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Output enriched SBOM file.",
)
def enrich_sbom_cmd(
    sbom_input: Path,
    repo_path: Path,
    coverage_path: Path | None,
    output_path: Path | None,
) -> None:
    """Enrich a CycloneDX or SPDX SBOM with ca9 reachability verdicts."""
    from ca9.sbom import enrich_sbom

    coverage_path = resolve_coverage(coverage_path, repo_path, auto_generate=False)

    try:
        sbom_data = json.loads(sbom_input.read_text())
    except json.JSONDecodeError as e:
        raise click.ClickException(f"Invalid JSON: {e}") from None

    try:
        enriched = enrich_sbom(sbom_data, repo_path, coverage_path)
    except ValueError as e:
        raise click.ClickException(str(e)) from None
    text = json.dumps(enriched, indent=2)

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text)
        click.echo(f"Enriched SBOM written to {output_path}", err=True)
    else:
        click.echo(text)


main.add_command(review_cmd)
main.add_command(guard_group)


if __name__ == "__main__":
    main()
