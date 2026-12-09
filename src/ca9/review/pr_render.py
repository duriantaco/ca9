"""Presentation-safe Markdown, table, and JSON renderers for ``ca9.pr-review.v1``."""

from __future__ import annotations

import json
import unicodedata
from typing import Any

from ca9.review.pr_diff import PRReviewReport
from ca9.review.render import _text

STICKY_COMMENT_MARKER = "<!-- ca9-pr-review -->"
DECISION_MARKER_PREFIX = "<!-- ca9-decision:"


def write_pr_json(report: PRReviewReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=True)


def _code(value: Any) -> str:
    """Render an inline Markdown code span safely without double-escaping underscores."""
    raw = "—" if value is None else str(value)
    sanitized = "".join(
        " "
        if character in "\n\r\t"
        else f"\\u{ord(character):04x}"
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else character
        for character in raw
    )
    if not sanitized:
        return "—"
    delim = "`"
    while delim in sanitized:
        delim += "`"
    if sanitized.startswith("`") or sanitized.endswith("`"):
        return f"{delim} {sanitized} {delim}"
    return f"{delim}{sanitized}{delim}"


def _safe_fence(code: str) -> str:
    """Neutralize control/bidi characters and choose a fence longer than any run in ``code``."""
    sanitized = "".join(
        character
        if character in "\n\t"
        else f"\\u{ord(character):04x}"
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else character
        for character in code
    )
    fence = "```"
    while fence in sanitized:
        fence += "`"
    return f"{fence}diff\n{sanitized.rstrip()}\n{fence}"


def write_pr_markdown(report: PRReviewReport) -> str:
    data = report.to_dict()
    summary = data["summary"]
    decision = data["decision"]
    badge = {
        "block": "BLOCK",
        "review": "REVIEW",
        "incomplete": "INCOMPLETE",
        "pass": "PASS",
    }.get(decision, str(decision).upper())

    lines = [
        STICKY_COMMENT_MARKER,
        f"{DECISION_MARKER_PREFIX}{decision} -->",
        f"## ca9 Supply-Chain PR Review — **{badge}**",
        "",
        (
            f"Diff: {_code(data['base_ref'])} → {_code(data['head_ref'])} · "
            f"Coverage: **{'complete' if data['complete'] else 'incomplete'}** · "
            f"Exit code: {_code(data['exit_code'])}"
        ),
        "",
        "| Surface | Count |",
        "|---|---:|",
        f"| Dependency changes reviewed | {summary['dependency_reviewed']} / {summary['dependency_changes']} |",
        f"| Behavioral upgrade blockers / warnings | {summary['dependency_blocks']} / {summary['dependency_warnings']} |",
        f"| Feed malware / Sentinel early warnings | {summary['feed_malware']} / {summary['sentinel_suspicious']} |",
        f"| New / slopsquat-risk packages | {summary['new_package_alerts']} |",
        f"| Hardening regressions | {summary['hardening_regressions']} |",
        f"| New agent / IDE config risks | {summary['agent_config_findings']} |",
        f"| New CI publish-job risks | {summary['ci_publish_findings']} |",
    ]

    deps = data["dependencies"]
    if deps["feed_malware"]:
        lines.extend(["", "### Known Malware Feed Matches", ""])
        for item in deps["feed_malware"]:
            pkg_ref = f"{item.get('ecosystem')}:{item.get('name')}@{item.get('version')}"
            lines.append(
                f"- **[BLOCK]** {_code(pkg_ref)} — {_text(item.get('reason') or item.get('title'))}"
            )

    if deps["sentinel_suspicious"]:
        lines.extend(["", "### Sentinel Early-Warning Matches", ""])
        for item in deps["sentinel_suspicious"]:
            action = str(item.get("action") or "warn").upper()
            pkg_ref = f"{item.get('ecosystem')}:{item.get('name')}@{item.get('version')}"
            lines.append(
                f"- **[{_text(action)}]** {_code(pkg_ref)} — "
                f"{_text(item.get('reason') or item.get('title'))}"
            )

    flagged_upgrades = [
        result for result in deps["results"] if result.get("block") or result.get("warn")
    ]
    if flagged_upgrades:
        lines.extend(["", "### Dependency Behavioral Diffs", ""])
        for result in flagged_upgrades:
            eco = result.get("ecosystem")
            name = result.get("name")
            old_ver = _text(result.get("old") or result.get("old_resolved") or "new")
            new_ver = _text(result.get("new"))
            lines.append(f"#### {_code(f'{eco}:{name}')} ({old_ver} → {new_ver})")
            lines.append("")
            for level in ("block", "warn"):
                for delta in result.get(level) or ():
                    raw_path = str(delta.get("path") or "")
                    line_num = delta.get("line")
                    raw_loc = f"{raw_path}:{line_num}" if line_num else raw_path
                    loc_display = _code(raw_loc) if raw_loc else "package"
                    lines.append(
                        f"- **[{level.upper()}] {_code(delta.get('kind'))}** "
                        f"({loc_display}): {_text(delta.get('detail') or delta.get('snippet'))}"
                    )
                    context = delta.get("context")
                    if isinstance(context, str) and context.strip():
                        summary_loc = _text(raw_loc or delta.get("kind"))
                        lines.extend(
                            [
                                "",
                                f"<details><summary>Code diff ({summary_loc})</summary>",
                                "",
                                _safe_fence(context),
                                "",
                                "</details>",
                                "",
                            ]
                        )
            identity_diff = result.get("identity_diff")
            if isinstance(identity_diff, str) and identity_diff.strip():
                lines.extend(
                    [
                        "<details><summary>Publisher / provenance identity diff</summary>",
                        "",
                        _safe_fence(identity_diff),
                        "",
                        "</details>",
                        "",
                    ]
                )

    if deps["package_histories"]:
        lines.extend(["", "### New / Slopsquat-Risk Packages", ""])
        for item in deps["package_histories"]:
            status = str(item.get("status") or "unknown").upper()
            age = item.get("age_days")
            age_str = f"{age:.1f}d old" if isinstance(age, (int, float)) else "unknown age"
            pkg_ref = f"{item.get('ecosystem')}:{item.get('name')}@{item.get('version')}"
            lines.append(
                f"- **[{_text(status)}]** {_code(pkg_ref)} ({_text(age_str)}, "
                f"{_text(item.get('release_count'))} releases): {_text(item.get('reason'))}"
            )

    if data["hardening_regressions"]:
        lines.extend(["", "### Install Hardening Regressions", ""])
        for item in data["hardening_regressions"]:
            path = _code(item.get("path") or "repo")
            lines.append(
                f"- **[REVIEW] {_code(item.get('kind'))}** ({path}): {_text(item.get('detail'))}"
            )

    if data["agent_config_findings"]:
        lines.extend(["", "### New Agent / IDE Config Risks", ""])
        for item in data["agent_config_findings"]:
            sev = _text(item.get("severity") or "MEDIUM")
            loc = _code(item.get("file") or "")
            lines.append(
                f"- **[{sev}] {_code(item.get('signal_type'))}** ({loc}): "
                f"{_text(item.get('title') or item.get('reason'))}"
            )

    if data["ci_publish_findings"]:
        lines.extend(["", "### New CI Publish-Job Risks", ""])
        for item in data["ci_publish_findings"]:
            sev = _text(item.get("severity") or "HIGH")
            loc = _code(item.get("file") or "")
            lines.append(
                f"- **[{sev}] {_code(item.get('signal_type'))}** ({loc}): "
                f"{_text(item.get('title') or item.get('reason'))}"
            )

    if data["issues"]:
        lines.extend(["", "### Incomplete Evidence / Notes", ""])
        for issue in data["issues"]:
            lines.append(f"- {_text(issue)}")

    if (
        decision == "pass"
        and not flagged_upgrades
        and not data["hardening_regressions"]
        and not data["agent_config_findings"]
        and not data["ci_publish_findings"]
        and not deps["package_histories"]
        and not deps["feed_malware"]
        and not deps["sentinel_suspicious"]
    ):
        lines.extend(
            [
                "",
                "No new supply-chain blockers, behavioral regressions, agent-config risks, "
                "or CI publish-job issues detected within this comparison scope.",
            ]
        )

    footer = "_Local static diff · zero package code executed · no SaaS upload_"
    if decision != "pass":
        footer = (
            "_Local static diff · zero package code executed · no SaaS upload · "
            "False positive? Configure `[review]` in `ca9.toml` or pass `--exclude`._"
        )
    lines.extend(["", "---", footer])

    return "\n".join(lines) + "\n"


def _safe_line(value: Any) -> str:
    text = str(value)
    return "".join(
        " "
        if character in "\n\r\t"
        else f"\\u{ord(character):04x}"
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else character
        for character in text
    )


def write_pr_table(report: PRReviewReport) -> str:
    data = report.to_dict()
    summary = data["summary"]
    lines = [
        f"ca9 review: {_safe_line(data['decision']).upper()} "
        f"({_safe_line(data['base_ref'])} -> {_safe_line(data['head_ref'])})",
        (
            f"Deps: {summary['dependency_reviewed']}/{summary['dependency_changes']} reviewed | "
            f"Dep blocks: {summary['dependency_blocks']} | Dep warns: {summary['dependency_warnings']} | "
            f"New-pkg alerts: {summary['new_package_alerts']}"
        ),
        (
            f"Hardening regressions: {summary['hardening_regressions']} | "
            f"Agent config: {summary['agent_config_findings']} | "
            f"CI publish: {summary['ci_publish_findings']}"
        ),
    ]
    deps = data["dependencies"]
    for item in deps["feed_malware"]:
        lines.append(
            f"  [BLOCK] malware {_safe_line(item.get('ecosystem'))}:{_safe_line(item.get('name'))}"
            f"@{_safe_line(item.get('version'))}: {_safe_line(item.get('reason'))}"
        )
    for item in deps["sentinel_suspicious"]:
        lines.append(
            f"  [{_safe_line(str(item.get('action') or 'warn').upper())}] sentinel "
            f"{_safe_line(item.get('ecosystem'))}:{_safe_line(item.get('name'))}"
            f"@{_safe_line(item.get('version'))}: {_safe_line(item.get('reason'))}"
        )
    for result in deps["results"]:
        for level in ("block", "warn"):
            for delta in result.get(level) or ():
                lines.append(
                    f"  [{level.upper()}] {_safe_line(result.get('ecosystem'))}:"
                    f"{_safe_line(result.get('name'))} {_safe_line(delta.get('kind'))}: "
                    f"{_safe_line(delta.get('detail') or delta.get('snippet'))}"
                )
    for item in deps["package_histories"]:
        lines.append(
            f"  [{_safe_line(str(item.get('status') or 'warn').upper())}] new_package "
            f"{_safe_line(item.get('ecosystem'))}:{_safe_line(item.get('name'))}"
            f"@{_safe_line(item.get('version'))}: {_safe_line(item.get('reason'))}"
        )
    for item in data["hardening_regressions"]:
        lines.append(
            f"  [REVIEW] hardening:{_safe_line(item.get('kind'))} "
            f"({_safe_line(item.get('path'))}): {_safe_line(item.get('detail'))}"
        )
    for item in data["agent_config_findings"]:
        lines.append(
            f"  [{_safe_line(item.get('severity'))}] agent_config:{_safe_line(item.get('signal_type'))} "
            f"({_safe_line(item.get('file'))}): {_safe_line(item.get('title'))}"
        )
    for item in data["ci_publish_findings"]:
        lines.append(
            f"  [{_safe_line(item.get('severity'))}] ci_publish:{_safe_line(item.get('signal_type'))} "
            f"({_safe_line(item.get('file'))}): {_safe_line(item.get('title'))}"
        )
    if data["issues"]:
        lines.append("Notes:")
        for issue in data["issues"]:
            lines.append(f"  - {_safe_line(issue)}")
    return "\n".join(lines) + "\n"
