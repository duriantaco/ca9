from __future__ import annotations

import hashlib
import html
import json
import sys
from pathlib import Path
from typing import TextIO

from ca9 import __version__
from ca9.models import Report, Verdict

_VERDICT_LABELS = {
    Verdict.REACHABLE: "REACHABLE",
    Verdict.UNREACHABLE_STATIC: "UNREACHABLE (static)",
    Verdict.UNREACHABLE_DYNAMIC: "UNREACHABLE (dynamic)",
    Verdict.INCONCLUSIVE: "INCONCLUSIVE",
}

_SARIF_LEVELS = {
    Verdict.REACHABLE: "error",
    Verdict.INCONCLUSIVE: "warning",
    Verdict.UNREACHABLE_STATIC: "note",
    Verdict.UNREACHABLE_DYNAMIC: "note",
}

_SEVERITY_RANKS = {
    "critical": "9.0",
    "high": "7.0",
    "medium": "4.0",
    "low": "1.0",
    "unknown": "0.0",
}


_SOURCE_LABELS = {
    "snyk": "Snyk",
    "dependabot": "Dependabot",
    "trivy": "Trivy",
    "grype": "Grype",
    "osv-scanner": "OSV-Scanner",
    "pip-audit": "pip-audit",
    "osv": "OSV",
}

_EVIDENCE_GAP_LABELS = {
    "non_python_ecosystem": "non-Python package (reachability currently evaluates Python/PyPI)",
    "version_scope_conflict": "conflicting version metadata in advisory",
    "incomplete_source_parse": "unreadable or unparseable Python source file",
    "unproven_import_name": (
        "guessed import name (run inside project venv for installed package metadata)"
    ),
    "indirect_use_signal": "possible non-import use (CLI, plugin, or config string)",
    "strict_test_non_execution": (
        "unobserved in supplied tests (strict mode treats test non-execution as inconclusive)"
    ),
    "missing_coverage": "imported without coverage measurement (pass --coverage coverage.json)",
    "incomplete_dependency_graph": "incomplete dependency graph or declared-only dependency",
    "other": "insufficient evidence",
}


def _source_label(source: str | None) -> str:
    if not source:
        return "SCA"
    return _SOURCE_LABELS.get(source.lower(), source)


def classify_inconclusive_gap(result) -> str:
    """Classify why an INCONCLUSIVE verdict lacked proof to suppress."""
    eco = (result.vulnerability.ecosystem or "").lower()
    if eco not in ("", "pypi", "python") and "reachability was not evaluated" in result.reason:
        return "non_python_ecosystem"

    ev = result.evidence
    if ev is not None:
        if ev.version_scope_conflict:
            return "version_scope_conflict"
        if ev.source_imports_complete is False:
            return "incomplete_source_parse"
        if ev.unproven_import_mappings:
            return "unproven_import_name"
        if ev.indirect_use_signals:
            return "indirect_use_signal"
        if (
            result.original_verdict == Verdict.UNREACHABLE_DYNAMIC
            or (ev.coverage_seen is False and ev.coverage_scope == "reported")
            or ev.api_call_sites_covered is False
        ):
            return "strict_test_non_execution"
        if ev.package_imported and (
            ev.coverage_seen is None
            or ev.coverage_scope
            in ("unavailable", "not_reported", "no_statements", "partial", "excluded")
        ):
            return "missing_coverage"
        if (
            ev.dependency_graph_unresolved
            or not ev.dependency_graph_available
            or ev.declared_direct_dependency
        ):
            return "incomplete_dependency_graph"

    if result.original_verdict == Verdict.UNREACHABLE_DYNAMIC:
        return "strict_test_non_execution"
    return "other"


def build_triage_funnel(report: Report) -> dict:
    """Summarize raw input alerts vs proven verdicts and explicit evidence gaps."""
    unreachable_static = sum(1 for r in report.results if r.verdict == Verdict.UNREACHABLE_STATIC)
    unreachable_dynamic = sum(1 for r in report.results if r.verdict == Verdict.UNREACHABLE_DYNAMIC)
    gaps: dict[str, int] = {}
    for r in report.results:
        if r.verdict == Verdict.INCONCLUSIVE:
            key = classify_inconclusive_gap(r)
            gaps[key] = gaps.get(key, 0) + 1
    ordered_gaps = dict(sorted(gaps.items(), key=lambda item: (-item[1], item[0])))
    suppressed_pct = round(report.unreachable_count / report.total * 100) if report.total > 0 else 0
    return {
        "input_source": report.input_source,
        "input_alerts": report.total + report.ignored_count,
        "active_alerts": report.total,
        "reachable": report.reachable_count,
        "unreachable": report.unreachable_count,
        "unreachable_static": unreachable_static,
        "unreachable_dynamic": unreachable_dynamic,
        "inconclusive": report.inconclusive_count,
        "policy_ignored": report.ignored_count,
        "suppressed_pct": suppressed_pct,
        "evidence_gaps": ordered_gaps,
    }


def _evidence_to_dict(evidence) -> dict | None:
    if evidence is None:
        return None
    d = {
        "version_in_range": evidence.version_in_range,
        "dependency_kind": evidence.dependency_kind,
        "dependency_graph_available": evidence.dependency_graph_available,
        "dependency_graph_source": evidence.dependency_graph_source,
        "declared_direct_dependency": evidence.declared_direct_dependency,
        "package_imported": evidence.package_imported,
        "submodule_imported": evidence.submodule_imported,
        "report_dependency_chain": list(evidence.report_dependency_chain),
        "affected_component_source": evidence.affected_component_source,
        "affected_component_confidence": evidence.affected_component_confidence,
        "coverage_seen": evidence.coverage_seen,
        "coverage_files": list(evidence.coverage_files),
        "coverage_scope": evidence.coverage_scope,
        "coverage_measured_files": list(evidence.coverage_measured_files),
        "coverage_unmeasured_targets": list(evidence.coverage_unmeasured_targets),
        "external_fetch_warnings": list(evidence.external_fetch_warnings),
    }
    if evidence.source_imports_complete is not None:
        d["source_imports_complete"] = evidence.source_imports_complete
    if evidence.version_scope_conflict:
        d["version_scope_conflict"] = evidence.version_scope_conflict
    if evidence.api_targets:
        d["api_targets"] = list(evidence.api_targets)
    if evidence.api_usage_seen is not None:
        d["api_usage_seen"] = evidence.api_usage_seen
    if evidence.api_usage_confidence is not None:
        d["api_usage_confidence"] = evidence.api_usage_confidence
    if evidence.api_usage_hits:
        d["api_usage_hits"] = [
            {
                "file": h.file_path,
                "line": h.line,
                "target": h.matched_target,
                "type": h.match_type,
                "snippet": h.code_snippet,
            }
            for h in evidence.api_usage_hits
        ]
    if evidence.api_call_sites_covered is not None:
        d["api_call_sites_covered"] = evidence.api_call_sites_covered
    if evidence.intel_rule_ids:
        d["intel_rule_ids"] = list(evidence.intel_rule_ids)
    if evidence.coverage_completeness_pct is not None:
        d["coverage_completeness_pct"] = evidence.coverage_completeness_pct
    if evidence.threat_intel is not None:
        ti = evidence.threat_intel
        d["threat_intel"] = ti.to_dict()
    if evidence.production_observed is not None:
        d["production_observed"] = evidence.production_observed
        d["production_trace_count"] = evidence.production_trace_count
    return d


def _component_to_dict(component) -> dict | None:
    if component is None:
        return None
    return {
        "submodule_paths": list(component.submodule_paths),
        "confidence": component.confidence,
        "extraction_source": component.extraction_source,
    }


def _advisory_to_dict(vuln) -> dict:
    advisory = {
        "ecosystem": vuln.ecosystem,
        "aliases": list(vuln.aliases),
        "cwes": list(vuln.cwes),
        "cpes": list(vuln.cpes),
        "source": vuln.advisory_source,
        "url": vuln.advisory_url,
        "published_at": vuln.published_at,
        "modified_at": vuln.modified_at,
        "fetched_at": vuln.fetched_at,
        "cache_stale": vuln.cache_stale,
    }
    if vuln.fixed_versions:
        advisory["fixed_versions"] = list(vuln.fixed_versions)
    return advisory


def _result_to_dict(r) -> dict:
    return {
        "id": r.vulnerability.id,
        "package": r.vulnerability.package_name,
        "version": r.vulnerability.package_version,
        "severity": r.vulnerability.severity,
        "title": r.vulnerability.title,
        "advisory": _advisory_to_dict(r.vulnerability),
        "verdict": r.verdict.value,
        "reason": r.reason,
        "imported_as": r.imported_as,
        "dependency_of": r.dependency_of,
        "executed_files": r.executed_files,
        "confidence_score": r.confidence_score,
        "original_verdict": r.original_verdict.value if r.original_verdict else None,
        "policy_adjustment": r.policy_adjustment,
        "blast_radius": r.blast_radius.to_dict()
        if r.blast_radius and hasattr(r.blast_radius, "to_dict")
        else None,
        "runtime_mitigations": r.runtime_mitigations,
        "runtime_adjusted_priority": r.runtime_adjusted_priority,
        "exploit_paths": [
            {
                "entry_point": {
                    "file": p.entry_point.file_path,
                    "function": p.entry_point.function_name,
                    "line": p.entry_point.line,
                },
                "steps": [
                    {
                        "file": s.file_path,
                        "function": s.function_name,
                        "line": s.line,
                    }
                    for s in p.steps
                ],
                "vulnerable_call": {
                    "file": p.vulnerable_call.file_path,
                    "function": p.vulnerable_call.function_name,
                    "line": p.vulnerable_call.line,
                    "snippet": p.vulnerable_call.code_snippet,
                },
                "vulnerable_target": p.vulnerable_target,
                "confidence": p.confidence,
            }
            for p in r.exploit_paths
        ]
        if r.exploit_paths
        else [],
        "threat_intel": r.threat_intel.to_dict() if r.threat_intel else None,
        "affected_component": _component_to_dict(r.affected_component),
        "evidence": _evidence_to_dict(r.evidence),
    }


def _ignored_result_to_dict(ignored) -> dict:
    data = _result_to_dict(ignored.result)
    data["ignored"] = True
    data["policy"] = ignored.policy
    data["policy_reason"] = ignored.reason
    data["owner"] = ignored.owner or None
    data["expires"] = ignored.expires
    return data


def report_to_dict(report: Report) -> dict:
    funnel = build_triage_funnel(report) if (report.total > 0 or report.ignored_count > 0) else None
    return {
        **({"scan_coverage": report.scan_coverage.to_dict()} if report.scan_coverage else {}),
        **({"input_source": report.input_source} if report.input_source else {}),
        **({"triage_funnel": funnel} if funnel else {}),
        "repo_path": report.repo_path,
        "coverage_path": report.coverage_path,
        "proof_standard": report.proof_standard,
        "warnings": list(report.warnings),
        "summary": {
            "total": report.total,
            "reachable": report.reachable_count,
            "unreachable": report.unreachable_count,
            "inconclusive": report.inconclusive_count,
            "ignored": report.ignored_count,
        },
        "results": [_result_to_dict(r) for r in report.results],
        "ignored_results": [_ignored_result_to_dict(r) for r in report.ignored_results],
    }


def write_json(report: Report, output: Path | TextIO | None = None) -> str:
    data = report_to_dict(report)
    text = json.dumps(data, indent=2)

    if isinstance(output, Path):
        output.write_text(text)
    elif output is not None:
        output.write(text)

    return text


def _write_output(text: str, output: Path | TextIO | None) -> None:
    if isinstance(output, Path):
        output.write_text(text)
    elif output is not None:
        output.write(text)


def _markdown_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def write_markdown(report: Report, output: Path | TextIO | None = None) -> str:
    funnel = build_triage_funnel(report) if (report.total > 0 or report.ignored_count > 0) else None
    lines = [
        "# ca9 Reachability Report",
        "",
        f"- Repository: `{report.repo_path}`",
        *(
            [f"- Input source: `{_source_label(report.input_source)}`"]
            if report.input_source
            else []
        ),
        f"- Coverage: `{report.coverage_path}`" if report.coverage_path else "- Coverage: none",
        f"- Proof standard: `{report.proof_standard}`",
        (
            f"- Summary: {report.total} total, {report.reachable_count} reachable, "
            f"{report.unreachable_count} unreachable, {report.inconclusive_count} inconclusive"
        ),
        f"- Ignored by policy: {report.ignored_count}",
    ]
    if funnel and report.input_source:
        lines.extend(
            [
                "",
                f"## Triage Funnel ({_source_label(report.input_source)} -> ca9 `{report.proof_standard}`)",
                "",
                "| Stage | Count | Notes |",
                "|---|---:|---|",
                f"| Input alerts | {funnel['input_alerts']} | Raw alerts from {_source_label(report.input_source)} |",
                f"| Fix now (reachable) | {funnel['reachable']} | Evidence confirms vulnerable code is reachable |",
                (
                    f"| Suppressed (unreachable) | {funnel['unreachable']} | "
                    f"{funnel['suppressed_pct']}% of active alerts proven unreachable "
                    f"({funnel['unreachable_static']} static, {funnel['unreachable_dynamic']} dynamic) |"
                ),
                f"| Needs review (inconclusive) | {funnel['inconclusive']} | Held back because proof is incomplete |",
                *(
                    [
                        f"| Ignored by policy | {funnel['policy_ignored']} | Suppressed by accepted-risk or baseline policy |"
                    ]
                    if funnel["policy_ignored"]
                    else []
                ),
            ]
        )
    if funnel and funnel["evidence_gaps"]:
        lines.extend(["", "## Evidence Gaps (Why Inconclusive)", ""])
        for gap_key, count in funnel["evidence_gaps"].items():
            label = _EVIDENCE_GAP_LABELS.get(gap_key, gap_key)
            lines.append(f"- **{count}x** {label}")

    lines.extend(
        [
            "",
            "| CVE | Package | Version | Severity | Verdict | Confidence | Reason |",
            "|---|---|---|---|---|---:|---|",
        ]
    )

    for result in report.results:
        vuln = result.vulnerability
        lines.append(
            "| "
            + " | ".join(
                [
                    _markdown_cell(vuln.id),
                    _markdown_cell(vuln.package_name),
                    _markdown_cell(vuln.package_version),
                    _markdown_cell(vuln.severity),
                    _markdown_cell(_VERDICT_LABELS[result.verdict]),
                    str(result.confidence_score),
                    _markdown_cell(result.reason),
                ]
            )
            + " |"
        )

    if report.ignored_results:
        lines.extend(
            [
                "",
                "## Ignored Findings",
                "",
                "| CVE | Package | Version | Verdict | Policy | Reason | Owner | Expires |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for ignored in report.ignored_results:
            result = ignored.result
            vuln = result.vulnerability
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(vuln.id),
                        _markdown_cell(vuln.package_name),
                        _markdown_cell(vuln.package_version),
                        _markdown_cell(_VERDICT_LABELS[result.verdict]),
                        _markdown_cell(ignored.policy),
                        _markdown_cell(ignored.reason),
                        _markdown_cell(ignored.owner),
                        _markdown_cell(ignored.expires),
                    ]
                )
                + " |"
            )

    if report.warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in report.warnings:
            lines.append(f"- {_markdown_cell(warning)}")

    text = "\n".join(lines) + "\n"
    _write_output(text, output)
    return text


def write_html(report: Report, output: Path | TextIO | None = None) -> str:
    rows = []
    for result in report.results:
        vuln = result.vulnerability
        rows.append(
            "<tr>"
            f"<td>{html.escape(vuln.id)}</td>"
            f"<td>{html.escape(vuln.package_name)}</td>"
            f"<td>{html.escape(vuln.package_version)}</td>"
            f"<td>{html.escape(vuln.severity)}</td>"
            f"<td>{html.escape(_VERDICT_LABELS[result.verdict])}</td>"
            f"<td>{result.confidence_score}</td>"
            f"<td>{html.escape(result.reason)}</td>"
            "</tr>"
        )

    ignored_html = ""
    if report.ignored_results:
        ignored_rows = []
        for ignored in report.ignored_results:
            result = ignored.result
            vuln = result.vulnerability
            ignored_rows.append(
                "<tr>"
                f"<td>{html.escape(vuln.id)}</td>"
                f"<td>{html.escape(vuln.package_name)}</td>"
                f"<td>{html.escape(vuln.package_version)}</td>"
                f"<td>{html.escape(_VERDICT_LABELS[result.verdict])}</td>"
                f"<td>{html.escape(ignored.policy)}</td>"
                f"<td>{html.escape(ignored.reason)}</td>"
                f"<td>{html.escape(ignored.owner)}</td>"
                f"<td>{html.escape(ignored.expires or '')}</td>"
                "</tr>"
            )
        ignored_html = f"""
  <h2>Ignored Findings</h2>
  <table>
    <thead>
      <tr><th>CVE</th><th>Package</th><th>Version</th><th>Verdict</th><th>Policy</th><th>Reason</th><th>Owner</th><th>Expires</th></tr>
    </thead>
    <tbody>
      {"".join(ignored_rows)}
    </tbody>
  </table>
"""

    funnel = build_triage_funnel(report) if (report.total > 0 or report.ignored_count > 0) else None
    source_html = (
        f"<p><strong>Input source:</strong> <code>{html.escape(_source_label(report.input_source))}</code></p>"
        if report.input_source
        else ""
    )
    gaps_html = ""
    if funnel and funnel["evidence_gaps"]:
        gap_items = "\n".join(
            f"<li><strong>{count}x</strong> {html.escape(_EVIDENCE_GAP_LABELS.get(gap_key, gap_key))}</li>"
            for gap_key, count in funnel["evidence_gaps"].items()
        )
        gaps_html = f"<h2>Evidence Gaps (Why Inconclusive)</h2>\n<ul>\n{gap_items}\n</ul>"

    warning_html = ""
    if report.warnings:
        warning_items = "\n".join(f"<li>{html.escape(w)}</li>" for w in report.warnings)
        warning_html = f"<h2>Warnings</h2>\n<ul>\n{warning_items}\n</ul>"

    text = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ca9 Reachability Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem; color: #17202a; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #d8dee4; padding: 0.5rem; text-align: left; vertical-align: top; }}
    th {{ background: #f6f8fa; }}
    code {{ background: #f6f8fa; padding: 0.1rem 0.25rem; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>ca9 Reachability Report</h1>
  <p><strong>Repository:</strong> <code>{html.escape(report.repo_path)}</code></p>
  {source_html}
  <p><strong>Coverage:</strong> {html.escape(report.coverage_path or "none")}</p>
  <p><strong>Proof standard:</strong> <code>{html.escape(report.proof_standard)}</code></p>
  <p><strong>Summary:</strong> {report.total} total, {report.reachable_count} reachable, {report.unreachable_count} unreachable, {report.inconclusive_count} inconclusive.</p>
  <p><strong>Ignored by policy:</strong> {report.ignored_count}</p>
  {gaps_html}
  <table>
    <thead>
      <tr><th>CVE</th><th>Package</th><th>Version</th><th>Severity</th><th>Verdict</th><th>Confidence</th><th>Reason</th></tr>
    </thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>
  {ignored_html}
  {warning_html}
</body>
</html>
"""
    _write_output(text, output)
    return text


def write_table(
    report: Report,
    output: TextIO | None = None,
    verbose: bool = False,
    show_confidence: bool = False,
    show_evidence_source: bool = False,
) -> str:
    if output is None:
        output = sys.stdout

    def _col_width(label: str, getter) -> int:
        if not report.results:
            return len(label)
        return max(len(label), *(len(getter(r)) for r in report.results))

    id_w = _col_width("CVE ID", lambda r: r.vulnerability.id)
    pkg_w = _col_width("Package", lambda r: r.vulnerability.package_name)
    sev_w = _col_width("Severity", lambda r: r.vulnerability.severity)
    ver_w = _col_width("Verdict", lambda r: _VERDICT_LABELS[r.verdict])

    header_parts = [
        f"{'CVE ID':<{id_w}}",
        f"{'Package':<{pkg_w}}",
        f"{'Severity':<{sev_w}}",
        f"{'Verdict':<{ver_w}}",
    ]
    if show_confidence:
        header_parts.append(f"{'Conf':>4}")
    if show_evidence_source:
        header_parts.append(f"{'Source':<20}")

    header = "  ".join(header_parts)
    sep = "-" * len(header)

    lines = [
        "",
        header,
        sep,
    ]

    seen_vuln_pkg: set[tuple[str, str]] = set()

    for r in report.results:
        label = _VERDICT_LABELS[r.verdict]
        group_key = (r.vulnerability.id, r.vulnerability.package_name.lower())
        is_repeat = group_key in seen_vuln_pkg
        seen_vuln_pkg.add(group_key)

        if is_repeat:
            ditto = '"'
            row_parts = [
                f"{'  +' + r.vulnerability.package_version:<{id_w}}",
                f"{ditto:<{pkg_w}}",
                f"{ditto:<{sev_w}}",
                f"{ditto:<{ver_w}}",
            ]
            if show_confidence:
                row_parts.append(f"{r.confidence_score:>4}")
            if show_evidence_source:
                row_parts.append(f"{'':<20}")
            row = "  ".join(row_parts)
            lines.append(row)
        else:
            row_parts = [
                f"{r.vulnerability.id:<{id_w}}",
                f"{r.vulnerability.package_name:<{pkg_w}}",
                f"{r.vulnerability.severity:<{sev_w}}",
                f"{label:<{ver_w}}",
            ]
            if show_confidence:
                row_parts.append(f"{r.confidence_score:>4}")
            if show_evidence_source:
                source = ""
                if r.evidence:
                    source = r.evidence.affected_component_source[:20]
                row_parts.append(f"{source:<20}")

            row = "  ".join(row_parts)
            lines.append(row)
            if verbose:
                lines.append(f"  {'':>{id_w}} -> {r.reason}")
                br = r.blast_radius
                if br and hasattr(br, "capabilities") and br.capabilities:
                    caps = ", ".join(br.capabilities)
                    lines.append(
                        f"  {'':>{id_w}} -> blast radius: {caps} [risk: {br.risk_level.upper()}]"
                    )
                    if br.risk_reasons:
                        for br_reason in br.risk_reasons[:3]:
                            lines.append(f"  {'':>{id_w}}    {br_reason}")
                if r.exploit_paths:
                    for ep in r.exploit_paths[:3]:
                        chain_parts = [f"{ep.entry_point.function_name}"]
                        for step in ep.steps:
                            chain_parts.append(step.function_name)
                        chain_parts.append(ep.vulnerable_call.function_name)
                        chain = " -> ".join(chain_parts)
                        lines.append(f"  {'':>{id_w}} -> exploit path: {chain}")
                if r.threat_intel:
                    ti = r.threat_intel
                    ti_parts = []
                    if ti.epss_score is not None:
                        pctl = (
                            f" ({ti.epss_percentile:.0%}ile)"
                            if ti.epss_percentile is not None
                            else ""
                        )
                        ti_parts.append(
                            f"EPSS: {ti.epss_score:.2f}{pctl} [{ti.epss_status}, {ti.epss_score_date}]"
                        )
                    else:
                        ti_parts.append("EPSS: unknown")
                    if ti.in_kev:
                        kev_info = f"CISA KEV [{ti.kev_status}, {ti.kev_catalog_date}]"
                        if ti.kev_due_date:
                            kev_info += f" (due {ti.kev_due_date})"
                        ti_parts.append(kev_info)
                    else:
                        ti_parts.append(
                            "CISA KEV: not listed"
                            if ti.in_kev is False and ti.kev_status == "current"
                            else "CISA KEV: unknown"
                        )
                    if ti_parts:
                        lines.append(f"  {'':>{id_w}} -> {', '.join(ti_parts)}")

    lines.append(sep)
    lines.append(
        f"Total: {report.total}  |  "
        f"Reachable: {report.reachable_count}  |  "
        f"Unreachable: {report.unreachable_count}  |  "
        f"Inconclusive: {report.inconclusive_count}"
    )
    if report.ignored_count:
        lines.append(f"Ignored by policy: {report.ignored_count}")
        if verbose:
            for ignored in report.ignored_results[:10]:
                vuln = ignored.result.vulnerability
                lines.append(
                    f"  {vuln.id} {vuln.package_name}@{vuln.package_version} "
                    f"ignored by {ignored.policy}: {ignored.reason}"
                )
    lines.append(f"Proof: {report.proof_standard}")

    funnel = build_triage_funnel(report) if (report.total > 0 or report.ignored_count > 0) else None
    if funnel and report.input_source:
        src = _source_label(report.input_source)
        lines.append("")
        lines.append(f"Triage funnel ({src} -> ca9 {report.proof_standard}):")
        lines.append(f"  Input alerts:   {funnel['input_alerts']}")
        lines.append(f"  Fix now:        {funnel['reachable']}  (reachable)")
        lines.append(
            f"  Suppressed:     {funnel['unreachable']}  "
            f"({funnel['suppressed_pct']}% — provably unreachable)"
        )
        lines.append(
            f"  Needs review:   {funnel['inconclusive']}  "
            "(inconclusive — refused to guess without proof)"
        )
        if funnel["policy_ignored"]:
            lines.append(f"  Policy ignored: {funnel['policy_ignored']}")

    if funnel and funnel["evidence_gaps"]:
        lines.append("")
        lines.append("Why ca9 did not suppress inconclusive findings:")
        for gap_key, count in funnel["evidence_gaps"].items():
            label = _EVIDENCE_GAP_LABELS.get(gap_key, gap_key)
            lines.append(f"  - {count}x {label}")

    if report.warnings:
        lines.append("")
        for warning in report.warnings:
            lines.append(f"Warning: {warning}")

    if report.total > 0 and report.unreachable_count > 0:
        pct = round(report.unreachable_count / report.total * 100)
        actionable = report.reachable_count + report.inconclusive_count
        lines.append("")
        lines.append(
            f"{pct}% of flagged CVEs are unreachable "
            f"— only {actionable} of {report.total} require action"
        )

    lines.append("")

    text = "\n".join(lines)
    output.write(text)
    return text


def _stable_fingerprint(vuln_id: str, package: str, version: str, verdict: str) -> str:
    data = f"{vuln_id}|{package}|{version}|{verdict}"
    return hashlib.sha256(data.encode()).hexdigest()[:32]


def write_sarif(report: Report, output: Path | TextIO | None = None) -> str:
    rules = []
    results = []
    seen_rule_ids: set[str] = set()

    sarif_items = [(r, None) for r in report.results] + [
        (ignored.result, ignored) for ignored in report.ignored_results
    ]

    for r, ignored in sarif_items:
        vuln = r.vulnerability
        rule_id = vuln.id

        if rule_id not in seen_rule_ids:
            seen_rule_ids.add(rule_id)
            rule = {
                "id": rule_id,
                "shortDescription": {"text": vuln.title or rule_id},
                "helpUri": vuln.advisory_url or f"https://osv.dev/vulnerability/{rule_id}",
                "properties": {
                    "security-severity": _SEVERITY_RANKS.get(vuln.severity.lower(), "0.0"),
                    "tags": ["security", "vulnerability"],
                    "ecosystem": vuln.ecosystem,
                },
            }
            if vuln.aliases:
                rule["properties"]["aliases"] = list(vuln.aliases)
            if vuln.cwes:
                rule["properties"]["cwes"] = list(vuln.cwes)
            if vuln.cpes:
                rule["properties"]["cpes"] = list(vuln.cpes)
            if vuln.description:
                rule["fullDescription"] = {"text": vuln.description}
            rules.append(rule)

        message_parts = [
            f"{vuln.package_name}@{vuln.package_version}: {vuln.title}",
            f"Verdict: {_VERDICT_LABELS[r.verdict]}",
            f"Reason: {r.reason}",
        ]
        if ignored is not None:
            message_parts.append(f"Ignored by policy: {ignored.policy} ({ignored.reason})")

        fingerprint = _stable_fingerprint(
            vuln.id, vuln.package_name, vuln.package_version, r.verdict.value
        )

        result = {
            "ruleId": rule_id,
            "level": _SARIF_LEVELS[r.verdict],
            "message": {"text": "\n".join(message_parts)},
            "fingerprints": {
                "ca9/v1": fingerprint,
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": r.imported_as or vuln.package_name,
                            "uriBaseId": "%SRCROOT%",
                        },
                    },
                },
            ],
            "properties": {
                "verdict": r.verdict.value,
                "package": vuln.package_name,
                "version": vuln.package_version,
                "severity": vuln.severity,
                "ecosystem": vuln.ecosystem,
                "aliases": list(vuln.aliases),
                "cwes": list(vuln.cwes),
                "cpes": list(vuln.cpes),
                "advisory_source": vuln.advisory_source,
                "advisory_url": vuln.advisory_url,
                "published_at": vuln.published_at,
                "modified_at": vuln.modified_at,
                "fetched_at": vuln.fetched_at,
                "cache_stale": vuln.cache_stale,
                "confidence_score": r.confidence_score,
                "proof_standard": report.proof_standard,
            },
        }

        if ignored is not None:
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": ignored.reason,
                }
            ]
            result["properties"]["policy_ignored"] = True
            result["properties"]["policy"] = ignored.policy
            result["properties"]["policy_reason"] = ignored.reason
            if ignored.owner:
                result["properties"]["policy_owner"] = ignored.owner
            if ignored.expires:
                result["properties"]["policy_expires"] = ignored.expires

        if r.evidence:
            result["properties"]["evidence"] = _evidence_to_dict(r.evidence)

        if r.dependency_of:
            result["properties"]["dependency_of"] = r.dependency_of
        if r.original_verdict:
            result["properties"]["original_verdict"] = r.original_verdict.value
        if r.policy_adjustment:
            result["properties"]["policy_adjustment"] = r.policy_adjustment
        if r.blast_radius and hasattr(r.blast_radius, "to_dict"):
            result["properties"]["blast_radius"] = r.blast_radius.to_dict()
        if r.exploit_paths:
            result["properties"]["exploit_path_count"] = len(r.exploit_paths)
        if r.threat_intel:
            ti = r.threat_intel
            result["properties"]["threat_intel"] = ti.to_dict()
        results.append(result)

    run = {
        "tool": {
            "driver": {
                "name": "ca9",
                "informationUri": "https://github.com/duriantaco/ca9",
                "version": __version__,
                "rules": rules,
            },
        },
        "results": results,
    }
    if report.warnings:
        run["properties"] = {"warnings": list(report.warnings)}
    if report.scan_coverage:
        run.setdefault("properties", {})["scan_coverage"] = report.scan_coverage.to_dict()

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }

    text = json.dumps(sarif, indent=2)

    if isinstance(output, Path):
        output.write_text(text)
    elif output is not None:
        output.write(text)

    return text
