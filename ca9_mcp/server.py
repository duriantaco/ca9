from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _MCPServer
    except ImportError as exc:
        _MCPServer = None
        _MCP_IMPORT_ERROR = exc
    else:
        _MCP_IMPORT_ERROR = None
else:
    _MCP_IMPORT_ERROR = None

if _MCPServer is not None:
    mcp = _MCPServer(
        "ca9",
        instructions=(
            "Local supply-chain defense: vet packages before install (slopsquatting, malware, "
            "release age, provenance), diff npm/PyPI dependency upgrade behavior with code hunks, "
            "audit AI agent/IDE/MCP configs and CI publish pipelines, and triage Python CVEs."
        ),
    )
else:
    mcp = None


def _tool():
    if mcp is None:
        return lambda func: func
    return mcp.tool()


def _json_response(payload: object) -> str:
    return json.dumps(payload, indent=2)


def _json_error(message: str, *, error_type: str | None = None, **extra: object) -> str:
    payload: dict[str, object] = {"error": message}
    if error_type:
        payload["error_type"] = error_type
    payload.update(extra)
    return _json_response(payload)


def _resolve_repo(repo_path: str) -> tuple[Path | None, str | None]:
    repo = Path(repo_path)
    if not repo.is_dir():
        return None, _json_error(f"Repository not found: {repo_path}")
    return repo, None


def _resolve_coverage_path(
    repo: Path,
    coverage_path: str | None,
) -> tuple[Path | None, str | None]:
    from ca9.coverage_provider import resolve_coverage

    cov_path = Path(coverage_path) if coverage_path else None
    if cov_path is not None and not cov_path.is_file():
        return None, _json_error(f"Coverage file not found: {coverage_path}")

    try:
        resolved = resolve_coverage(cov_path, repo, auto_generate=False)
    except Exception as exc:
        return None, _json_error(
            f"Failed to resolve coverage data: {exc}",
            error_type=type(exc).__name__,
        )

    return resolved, None


def _load_json_file(path: Path, label: str) -> tuple[object | None, str | None]:
    try:
        raw = path.read_text()
    except OSError as exc:
        return None, _json_error(
            f"Cannot read {label}: {exc}",
            error_type=type(exc).__name__,
        )

    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, _json_error(
            f"Invalid JSON in {label}: {exc}",
            error_type=type(exc).__name__,
        )


def _load_report_vulnerabilities(report_path: str) -> tuple[list | None, str | None]:
    from ca9.parsers import detect_parser

    report_file = Path(report_path)
    if not report_file.is_file():
        return None, _json_error(f"Report file not found: {report_path}")

    data, error = _load_json_file(report_file, f"report file {report_path}")
    if error:
        return None, error

    try:
        parser = detect_parser(report_file)
    except ValueError as exc:
        return None, _json_error(str(exc), error_type=type(exc).__name__)

    try:
        return parser.parse(data), None
    except Exception as exc:
        return None, _json_error(
            f"Failed to parse report {report_path}: {exc}",
            error_type=type(exc).__name__,
        )


@_tool()
def check_reachability(
    report_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    format: str = "json",
    proof_standard: str = "strict",
) -> str:
    from ca9.engine import analyze
    from ca9.report import report_to_dict, write_table

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    vulnerabilities, error = _load_report_vulnerabilities(report_path)
    if error:
        return error

    if format not in ("json", "table"):
        return _json_error("Unsupported format. Use 'json' or 'table'.", error_type="ValueError")

    if not vulnerabilities:
        return _json_response({"results": [], "summary": {"total": 0}})

    try:
        report = analyze(vulnerabilities, repo, cov_path, proof_standard=proof_standard)
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )

    if format == "table":
        buf = io.StringIO()
        write_table(report, buf, verbose=True, show_confidence=True)
        return buf.getvalue()

    return _json_response(report_to_dict(report))


@_tool()
def scan_dependencies(
    repo_path: str = ".",
    coverage_path: str | None = None,
    proof_standard: str = "strict",
) -> str:
    from ca9.engine import analyze
    from ca9.report import report_to_dict
    from ca9.scanner import scan_repository

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    try:
        vulnerabilities, inventory = scan_repository(repo)
    except (ConnectionError, ValueError) as exc:
        return _json_error(str(exc), error_type=type(exc).__name__)

    coverage = inventory.coverage()
    context = {
        "packages_scanned": len(inventory.packages),
        "inventory_source": inventory.source,
        "inventory_warnings": list(inventory.warnings),
        "scan_coverage": coverage.to_dict(),
    }
    if not vulnerabilities:
        message = (
            "No known vulnerabilities found in scanned packages."
            if coverage.complete
            else "Dependency scan incomplete."
        )
        return _json_response({"message": message, **context})

    try:
        report = analyze(vulnerabilities, repo, cov_path, proof_standard=proof_standard)
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )
    report.warnings = list(inventory.warnings) + report.warnings
    result = {**report_to_dict(report), **context}
    return _json_response(result)


@_tool()
def check_coverage_quality(
    coverage_path: str | None = None,
    repo_path: str = ".",
) -> str:
    from ca9.analysis.coverage_reader import (
        get_coverage_completeness,
        get_covered_files,
    )

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    if cov_path is None or not cov_path.is_file():
        return _json_response(
            {
                "error": "No coverage data found. Run pytest with pytest-cov or provide a coverage.json path.",
            }
        )

    coverage_data, error = _load_json_file(cov_path, f"coverage file {cov_path}")
    if error:
        return error
    if not isinstance(coverage_data, dict):
        return _json_error("Coverage file must contain a JSON object.", error_type="ValueError")
    pct = get_coverage_completeness(coverage_data)
    covered_files = get_covered_files(coverage_data)

    if pct is None:
        trust_tier = "unknown"
        recommendation = "Coverage file lacks totals — cannot assess quality."
    elif pct >= 80:
        trust_tier = "high"
        recommendation = (
            "Overall test coverage is high. Note that strict mode keeps test non-execution "
            "inconclusive unless dependency site-packages statements are explicitly measured."
        )
    elif pct >= 50:
        trust_tier = "moderate"
        recommendation = (
            "Moderate repository coverage. Measure site-packages directly for dynamic reachability "
            "evidence; strict mode treats unmeasured non-execution as inconclusive."
        )
    elif pct >= 30:
        trust_tier = "low"
        recommendation = "Coverage is sparse. Dynamic execution signals have limited scope."
    else:
        trust_tier = "very_low"
        recommendation = "Coverage is very sparse. Dynamic execution signals are minimal."

    return _json_response(
        {
            "coverage_path": str(cov_path),
            "percent_covered": pct,
            "trust_tier": trust_tier,
            "files_with_execution": len(covered_files),
            "recommendation": recommendation,
        }
    )


@_tool()
def explain_verdict(
    vuln_id: str,
    package_name: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    proof_standard: str = "strict",
) -> str:
    from ca9.engine import analyze
    from ca9.report import report_to_dict
    from ca9.scanner import scan_repository

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path=coverage_path)
    if error:
        return error

    try:
        vulnerabilities, inventory = scan_repository(repo)
    except (ConnectionError, ValueError) as exc:
        return _json_error(str(exc), error_type=type(exc).__name__)

    target_id = vuln_id.strip()
    target_pkg = package_name.strip().lower()
    matching = [
        v
        for v in vulnerabilities
        if (v.id == target_id or target_id in (v.aliases or ()))
        and (not target_pkg or v.package_name.lower() == target_pkg)
    ]

    if not matching:
        pkg_vulns = [
            v.id for v in vulnerabilities if target_pkg and v.package_name.lower() == target_pkg
        ]
        return _json_response(
            {
                "error": f"No vulnerability found matching id='{vuln_id}' and package='{package_name}'.",
                "hint": "Run scan_dependencies first to see all known vulnerabilities.",
                "packages_scanned": len(inventory.packages),
                "inventory_warnings": list(inventory.warnings),
                "scan_coverage": inventory.coverage().to_dict(),
                "package_vulnerabilities": pkg_vulns,
            }
        )

    try:
        report = analyze(matching, repo, cov_path, proof_standard=proof_standard)
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )
    data = report_to_dict(report)

    for result in data.get("results", []):
        if result["id"] == target_id or target_id in (result.get("aliases") or ()):
            return _json_response(result)

    return _json_response({"error": "Analysis produced no results for the given vulnerability."})


@_tool()
def generate_vex(
    report_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    proof_standard: str = "strict",
) -> str:
    """Generate an OpenVEX document with reachability-backed exploitability statements."""
    from ca9.engine import analyze
    from ca9.vex import write_openvex

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    vulnerabilities, error = _load_report_vulnerabilities(report_path)
    if error:
        return error
    if not vulnerabilities:
        return _json_response({"statements": []})

    try:
        report = analyze(vulnerabilities, repo, cov_path, proof_standard=proof_standard)
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )
    return write_openvex(report)


@_tool()
def generate_remediation_plan(
    report_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    proof_standard: str = "strict",
    scan_caps: bool = False,
) -> str:
    """Generate prioritized remediation actions with compensating controls for reachable CVEs."""
    from ca9.engine import analyze
    from ca9.remediation import generate_remediation_plan as _gen_plan
    from ca9.remediation import remediation_plan_to_dict

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    vulnerabilities, error = _load_report_vulnerabilities(report_path)
    if error:
        return error
    if not vulnerabilities:
        return _json_response({"summary": {"total": 0}, "actions": []})

    try:
        report = analyze(
            vulnerabilities,
            repo,
            cov_path,
            proof_standard=proof_standard,
            scan_capabilities=scan_caps,
        )
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )
    plan = _gen_plan(report)
    return _json_response(remediation_plan_to_dict(plan))


@_tool()
def scan_capabilities(
    repo_path: str = ".",
) -> str:
    """Scan a repository for AI capabilities (MCP servers, LLM providers, agent tools, egress, etc.)."""
    from ca9.capabilities.scanner import scan_repository

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    try:
        aibom = scan_repository(repo, quiet=True)
    except Exception as exc:
        return _json_error(
            f"Capability scan failed: {exc}",
            error_type=type(exc).__name__,
        )
    bom_dict = aibom.to_dict()
    bom_dict["summary"] = {
        "components": len(aibom.components),
        "capabilities": sum(len(s.properties) for s in aibom.services),
    }
    return _json_response(bom_dict)


@_tool()
def check_blast_radius(
    report_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    proof_standard: str = "strict",
) -> str:
    """Analyze CVE reachability WITH capability blast radius for reachable vulns."""
    from ca9.engine import analyze
    from ca9.report import report_to_dict

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    vulnerabilities, error = _load_report_vulnerabilities(report_path)
    if error:
        return error

    if not vulnerabilities:
        return _json_response({"results": [], "summary": {"total": 0}})

    try:
        report = analyze(
            vulnerabilities,
            repo,
            cov_path,
            proof_standard=proof_standard,
            scan_capabilities=True,
        )
    except Exception as exc:
        return _json_error(
            f"Reachability analysis failed: {exc}",
            error_type=type(exc).__name__,
        )
    return _json_response(report_to_dict(report))


@_tool()
def trace_exploit_path(
    report_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
    vuln_id: str | None = None,
) -> str:
    """Trace exploit paths from entry points to vulnerable API call sites for reachable CVEs."""
    from ca9.engine import analyze

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    vulnerabilities, error = _load_report_vulnerabilities(report_path)
    if error:
        return error
    if not vulnerabilities:
        return _json_response({"paths": []})

    try:
        report = analyze(
            vulnerabilities,
            repo,
            cov_path,
            proof_standard="balanced",
            trace_exploit_paths=True,
        )
    except Exception as exc:
        return _json_error(
            f"Exploit path tracing failed: {exc}",
            error_type=type(exc).__name__,
        )

    results = report.results
    if vuln_id:
        results = [r for r in results if r.vulnerability.id == vuln_id]

    output = []
    for r in results:
        if not r.exploit_paths:
            continue
        output.append(
            {
                "vuln_id": r.vulnerability.id,
                "package": r.vulnerability.package_name,
                "paths": [
                    {
                        "entry": f"{p.entry_point.file_path}:{p.entry_point.line}",
                        "target": p.vulnerable_target,
                        "depth": len(p.steps) + 2,
                        "confidence": p.confidence,
                    }
                    for p in r.exploit_paths
                ],
            }
        )

    return _json_response(output)


@_tool()
def lookup_threat_intel(
    cve_ids: str,
) -> str:
    """Look up EPSS scores and CISA KEV status for CVE IDs (comma-separated)."""
    from ca9.threat_intel import fetch_threat_intel_batch

    ids = [c.strip() for c in cve_ids.split(",") if c.strip()]
    if not ids:
        return _json_response({"error": "No CVE IDs provided"})

    try:
        data = fetch_threat_intel_batch(ids)
    except Exception as exc:
        return _json_error(
            f"Threat intel lookup failed: {exc}",
            error_type=type(exc).__name__,
        )
    result = {}
    for cve_id, ti in data.items():
        result[cve_id] = {
            "epss_score": ti.epss_score,
            "epss_percentile": ti.epss_percentile,
            "in_kev": ti.in_kev,
            "kev_due_date": ti.kev_due_date,
        }

    return _json_response(result)


@_tool()
def enrich_sbom(
    sbom_path: str,
    repo_path: str = ".",
    coverage_path: str | None = None,
) -> str:
    """Enrich a CycloneDX or SPDX SBOM with ca9 reachability verdicts."""
    from ca9.sbom import enrich_sbom as _enrich

    sbom_file = Path(sbom_path)
    if not sbom_file.is_file():
        return _json_response({"error": f"SBOM file not found: {sbom_path}"})

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    cov_path, error = _resolve_coverage_path(repo, coverage_path)
    if error:
        return error

    sbom_data, error = _load_json_file(sbom_file, f"SBOM file {sbom_path}")
    if error:
        return error

    try:
        enriched = _enrich(sbom_data, repo, cov_path)
    except ValueError as exc:
        return _json_error(str(exc), error_type=type(exc).__name__)
    except Exception as exc:
        return _json_error(
            f"SBOM enrichment failed: {exc}",
            error_type=type(exc).__name__,
        )
    return _json_response(enriched)


@_tool()
def ingest_sarif(
    sarif_path: str,
    repo_path: str = ".",
    format: str = "json",
) -> str:
    """Normalize SARIF static-analysis output into ca9 evidence findings."""
    from ca9.ingest.sarif import (
        evidence_report_to_json,
        evidence_report_to_table,
        load_sarif_report,
    )

    sarif_file = Path(sarif_path)
    if not sarif_file.is_file():
        return _json_error(f"SARIF file not found: {sarif_path}")

    repo, error = _resolve_repo(repo_path)
    if error:
        return error

    if format not in ("json", "table"):
        return _json_error("Unsupported format. Use 'json' or 'table'.", error_type="ValueError")

    try:
        report = load_sarif_report(sarif_file, repo_path=repo)
    except json.JSONDecodeError as exc:
        return _json_error(
            f"Invalid JSON in SARIF file {sarif_path}: {exc}",
            error_type=type(exc).__name__,
        )
    except (OSError, ValueError) as exc:
        return _json_error(str(exc), error_type=type(exc).__name__)

    if format == "table":
        return evidence_report_to_table(report)
    return evidence_report_to_json(report)


@_tool()
def vet_package(
    ecosystem: str,
    name: str,
    version: str | None = None,
    min_age_hours: int = 24,
    offline: bool = False,
) -> str:
    """Vet an npm or PyPI package before installing (malware, Sentinel, slopsquatting, age, provenance)."""
    from ca9 import api
    from ca9.guard.evaluator import evaluate_package

    eco = ecosystem.strip().lower()
    if eco not in {"pypi", "npm"}:
        return _json_error("ecosystem must be 'pypi' or 'npm'", error_type="ValueError")
    clean_name = name.strip() if isinstance(name, str) else ""
    if not clean_name:
        return _json_error("name must be a non-empty package name", error_type="ValueError")
    clean_version = version.strip() if isinstance(version, str) and version.strip() else None

    try:
        report = evaluate_package(
            eco,
            clean_name,
            clean_version,
            offline=offline,
            min_age_hours=max(0, int(min_age_hours)),
        )
    except Exception as exc:
        return _json_error(f"Package vetting failed: {exc}", error_type=type(exc).__name__)

    payload = report.to_dict()
    if clean_version and not offline:
        try:
            provenance = api.check_provenance(eco, clean_name, clean_version)
        except Exception as exc:
            provenance = {"status": "unknown", "reason": f"provenance check failed: {exc}"}
        payload["provenance"] = provenance
        if provenance.get("status") == "regressed":
            reason = str(
                provenance.get("reason") or f"{clean_name} {clean_version} lost publish provenance."
            )
            payload["findings"].append(
                {
                    "action": "block",
                    "code": "provenance_regression",
                    "target": f"{eco}:{clean_name}@{clean_version}",
                    "reason": reason,
                    "remediation": (
                        "Verify why publish provenance dropped before installing this release."
                    ),
                    "evidence": dict(provenance.get("evidence") or {}),
                }
            )
            payload["decision"] = "block"
            payload["reason"] = (
                f"[provenance_regression] {eco}:{clean_name}@{clean_version}: {reason}"
            )
    return _json_response(payload)


@_tool()
def review_dependency_upgrade(
    ecosystem: str,
    name: str,
    new_version: str,
    old_version: str | None = None,
    context_lines: int = 15,
    identity_diff_bytes: int = 50_000,
) -> str:
    """Diff old and new npm/PyPI package artifacts statically and return behavioral deltas + sanitized code hunks."""
    from ca9 import api

    eco = ecosystem.strip().lower()
    if eco not in {"pypi", "npm"}:
        return _json_error("ecosystem must be 'pypi' or 'npm'", error_type="ValueError")
    clean_name = name.strip() if isinstance(name, str) else ""
    clean_new = new_version.strip() if isinstance(new_version, str) else ""
    if not clean_name or not clean_new:
        return _json_error(
            "name and new_version must be non-empty strings", error_type="ValueError"
        )
    try:
        ctx_lines = max(0, min(int(context_lines), 200))
        id_bytes = max(0, min(int(identity_diff_bytes), 200_000))
    except (TypeError, ValueError) as exc:
        return _json_error(f"Invalid numeric option: {exc}", error_type="ValueError")

    pair: dict[str, object] = {
        "ecosystem": eco,
        "name": clean_name,
        "old": old_version.strip()
        if isinstance(old_version, str) and old_version.strip()
        else None,
        "new": clean_new,
    }
    if pair["old"] is None:
        pair["added"] = True
    try:
        report = api.review_upgrades(
            [pair],
            options={
                "context_lines": ctx_lines,
                "identity_diff_bytes": id_bytes,
            },
        )
    except Exception as exc:
        return _json_error(f"Upgrade review failed: {exc}", error_type=type(exc).__name__)
    return _json_response(report)


@_tool()
def review_pr_supply_chain(
    repo_path: str = ".",
    base_ref: str = "HEAD",
    head_ref: str | None = None,
    offline: bool = False,
    format: str = "json",
) -> str:
    """Run the 4-surface PR supply-chain diff (dependency upgrades, hardening regressions, agent configs, CI publish jobs)."""
    from ca9.review.pr_diff import review_git_diff
    from ca9.review.pr_render import write_pr_json, write_pr_markdown

    repo, error = _resolve_repo(repo_path)
    if error:
        return error
    if format not in ("json", "markdown"):
        return _json_error("Unsupported format. Use 'json' or 'markdown'.", error_type="ValueError")

    clean_base = base_ref.strip() if isinstance(base_ref, str) else ""
    clean_head = head_ref.strip() if isinstance(head_ref, str) and head_ref.strip() else None
    use_merge_base = False
    if clean_head is None and "..." in clean_base:
        left, right = clean_base.split("...", 1)
        clean_base = left.strip()
        clean_head = right.strip() or None
        use_merge_base = True
    elif clean_head is None and ".." in clean_base:
        left, right = clean_base.split("..", 1)
        clean_base = left.strip()
        clean_head = right.strip() or None

    if not clean_base:
        return _json_error("base_ref must be a non-empty Git ref.", error_type="ValueError")

    try:
        report = review_git_diff(
            repo,
            base_ref=clean_base,
            head_ref=clean_head,
            use_merge_base=use_merge_base,
            offline=offline,
        )
    except Exception as exc:
        hint = (
            "Ensure the repository has at least one commit and the base ref is fetched locally."
            if "Git ref not found" in str(exc)
            else None
        )
        return _json_error(
            str(exc),
            error_type=type(exc).__name__,
            **({"hint": hint} if hint else {}),
        )
    return write_pr_markdown(report) if format == "markdown" else write_pr_json(report)


@_tool()
def audit_agent_configs(repo_path: str = ".") -> str:
    """Scan committed AI agent, IDE, and MCP config files (.claude, .cursor, .codex, .vscode, .mcp.json) for risks."""
    from ca9 import api

    repo, error = _resolve_repo(repo_path)
    if error:
        return error
    return _json_response(api.agent_config(repo))


@_tool()
def audit_repo_trust(
    repo_path: str = ".",
    scan_workflows: bool = True,
    scan_agent_configs: bool = True,
) -> str:
    """Audit repository supply-chain posture: installs, feed malware/Sentinel, CI publish jobs, agent configs, and hardening."""
    from ca9.package_policy import load_effective_package_policy
    from ca9.protect import build_protect_report

    repo, error = _resolve_repo(repo_path)
    if error:
        return error
    try:
        policy = load_effective_package_policy(cwd=repo)
        report = build_protect_report(
            repo,
            policy,
            scan_workflows=scan_workflows,
            scan_agent_configs=scan_agent_configs,
        )
    except Exception as exc:
        return _json_error(str(exc), error_type=type(exc).__name__)
    return _json_response(report.to_dict())


@_tool()
def pin_mcp_server(
    command: str,
    args: list[str] | None = None,
    version: str | None = None,
) -> str:
    """Parse an MCP server launch command (npx, uvx, docker, etc.) and return its pinned argv when version is supplied."""
    from ca9 import api

    parsed = api.parse_mcp_server(command, args, version=version)
    if parsed is None:
        return _json_error("Could not parse MCP server launch command.", error_type="ValueError")
    return _json_response(parsed)


def main():
    if mcp is None:
        print(
            "ca9-mcp requires the optional MCP dependency. Install with: pip install ca9[mcp]",
            file=sys.stderr,
        )
        if _MCP_IMPORT_ERROR is not None:
            print(f"Import error: {_MCP_IMPORT_ERROR}", file=sys.stderr)
        raise SystemExit(1)

    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport in {"sse", "streamable-http"}:
        mcp.run(transport=transport)
    else:
        mcp.run(transport="stdio")
