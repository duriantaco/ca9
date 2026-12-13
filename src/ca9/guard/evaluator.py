"""Supply-chain guardrail evaluator for coding-agent PreToolUse hooks and CLI checks."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlparse

from packaging.utils import canonicalize_name

from ca9 import api
from ca9.agent_config import impersonation
from ca9.guard.parser import PackageIntent, extract_package_intents
from ca9.realtime_alerts import load_recent_alerts, match_recent_alerts

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib

GUARD_SCHEMA = "ca9.guard.v1"

_AGENT_CONFIG_DIRS = frozenset(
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
_AGENT_CONFIG_FILES = frozenset({".mcp.json", "mcp.json", "opencode.json", "opencode.jsonc"})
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
# Well-known established ecosystem packages that mention vendor brands legitimately
_ESTABLISHED_ECOSYSTEM_BRAND_ALLOWLIST: dict[str, frozenset[str]] = {
    "pypi": frozenset(
        {
            "openai-whisper",
            "langchain-openai",
            "langchain-anthropic",
            "langchain-google-genai",
            "llama-index-llms-openai",
            "llama-index-llms-anthropic",
            "google-gemini",
            "claudette",
            "pydantic-ai",
        }
    ),
    "npm": frozenset(
        {
            "@ai-sdk/openai",
            "@ai-sdk/anthropic",
            "@ai-sdk/google",
            "@langchain/openai",
            "@langchain/anthropic",
            "@langchain/google-genai",
        }
    ),
}


# Iconic ecosystem library names (len >= 4, non-generic) used to detect
# LLM package-name conflations (e.g. "react-codeshift", "requests-httpx")
# ONLY on unestablished ("new" / "thin_history") packages so legitimate
# established integration packages never trigger false positives.
_CONFLATION_ANCHORS: dict[str, frozenset[str]] = {
    "pypi": frozenset(
        {
            "aiohttp",
            "alembic",
            "anthropic",
            "anyio",
            "beautifulsoup",
            "boto3",
            "botocore",
            "celery",
            "click",
            "cryptography",
            "django",
            "fastapi",
            "flask",
            "grpcio",
            "gunicorn",
            "httpx",
            "jinja2",
            "langchain",
            "langgraph",
            "litellm",
            "matplotlib",
            "mypy",
            "numpy",
            "openai",
            "openpyxl",
            "orjson",
            "pandas",
            "paramiko",
            "pillow",
            "playwright",
            "psycopg",
            "psycopg2",
            "pyarrow",
            "pydantic",
            "pyjwt",
            "pymongo",
            "pytest",
            "pytorch",
            "pyyaml",
            "redis",
            "requests",
            "ruff",
            "scikit",
            "scipy",
            "scrapy",
            "selenium",
            "sentry",
            "sqlalchemy",
            "starlette",
            "streamlit",
            "tensorflow",
            "torch",
            "transformers",
            "urllib3",
            "uvicorn",
            "werkzeug",
        }
    ),
    "npm": frozenset(
        {
            "angular",
            "anthropic",
            "autoprefixer",
            "axios",
            "babel",
            "chalk",
            "commander",
            "cypress",
            "dayjs",
            "dotenv",
            "drizzle",
            "esbuild",
            "eslint",
            "express",
            "fastify",
            "graphql",
            "hono",
            "ioredis",
            "jest",
            "jscodeshift",
            "lodash",
            "mongoose",
            "next",
            "nextjs",
            "nodemon",
            "nuxt",
            "openai",
            "playwright",
            "postcss",
            "prettier",
            "prisma",
            "puppeteer",
            "react",
            "redux",
            "rollup",
            "rxjs",
            "semver",
            "sharp",
            "socketio",
            "svelte",
            "tailwind",
            "tailwindcss",
            "tanstack",
            "trpc",
            "typescript",
            "undici",
            "vite",
            "vitest",
            "webpack",
            "yargs",
            "zod",
        }
    ),
}

_GITHUB_REPO_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    re.I,
)
_SETUP_CFG_NAME_RE = re.compile(r"^\s*name\s*=\s*([A-Za-z0-9_.-]+)\s*$", re.M)


def detect_package_conflation(ecosystem: str, name: str) -> tuple[str, ...] | None:
    """Detect when a package name blends two or more iconic ecosystem libraries."""
    anchors = _CONFLATION_ANCHORS.get(ecosystem.lower())
    if not anchors:
        return None
    bare = name.lower()
    if bare.startswith("@") and "/" in bare:
        bare = bare.split("/", 1)[1]
    tokens = [tok for tok in re.split(r"[-_./]+", bare) if tok]
    matched: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if tok in anchors and tok not in seen:
            seen.add(tok)
            matched.append(tok)
    if len(matched) >= 2:
        return tuple(matched)
    return None


def _fetch_raw_text(url: str, timeout: float = 3.0) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": "ca9-guard"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(256 * 1024).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, TimeoutError):
        return None


def _verify_github_source_repo(
    ecosystem: str,
    package_name: str,
    source_url: str,
) -> dict[str, Any] | None:
    """Bidirectional DTM check: verify whether a claimed GitHub repo declares ``package_name``.

    Returns mismatch details only when a root non-monorepo manifest is fetched and
    explicitly declares a different package name (near-zero false positive rate).
    Returns ``None`` if verified, inconclusive, monorepo, or network unavailable.
    """
    m = _GITHUB_REPO_URL_RE.match(source_url.strip())
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    base = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD"

    eco = ecosystem.lower()
    if eco == "npm":
        raw = _fetch_raw_text(f"{base}/package.json")
        if not raw:
            return None
        try:
            manifest = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(manifest, dict):
            return None
        # Skip monorepos / private workspace roots to avoid false positives.
        if manifest.get("workspaces") or manifest.get("private") is True:
            return None
        declared = manifest.get("name")
        if not isinstance(declared, str) or not declared.strip():
            return None
        declared_clean = declared.strip().lower()
        requested_clean = package_name.strip().lower()
        if declared_clean == requested_clean:
            return None
        return {
            "source_url": source_url,
            "manifest": "package.json",
            "declared_name": declared.strip(),
            "requested_name": package_name,
        }

    if eco == "pypi":
        raw_toml = _fetch_raw_text(f"{base}/pyproject.toml")
        declared_name: str | None = None
        manifest_name = ""
        if raw_toml:
            try:
                parsed = tomllib.loads(raw_toml)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                # Skip uv/poetry workspace roots
                uv_tool = (parsed.get("tool") or {}).get("uv") or {}
                if isinstance(uv_tool, dict) and uv_tool.get("workspace"):
                    return None
                project = parsed.get("project")
                if isinstance(project, dict) and isinstance(project.get("name"), str):
                    declared_name = project["name"].strip()
                    manifest_name = "pyproject.toml"
                else:
                    poetry = (parsed.get("tool") or {}).get("poetry") or {}
                    if isinstance(poetry, dict) and isinstance(poetry.get("name"), str):
                        declared_name = poetry["name"].strip()
                        manifest_name = "pyproject.toml"
        if not declared_name:
            raw_cfg = _fetch_raw_text(f"{base}/setup.cfg")
            if raw_cfg:
                cfg_match = _SETUP_CFG_NAME_RE.search(raw_cfg)
                if cfg_match:
                    declared_name = cfg_match.group(1).strip()
                    manifest_name = "setup.cfg"
        if not declared_name:
            return None
        if canonicalize_name(declared_name) == canonicalize_name(package_name):
            return None
        return {
            "source_url": source_url,
            "manifest": manifest_name,
            "declared_name": declared_name,
            "requested_name": package_name,
        }

    return None


@dataclass(frozen=True)
class GuardFinding:
    """Single actionable guardrail finding."""

    action: str  # "block" | "warn"
    code: str
    target: str
    reason: str
    remediation: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": self.action,
            "code": self.code,
            "target": self.target,
            "reason": self.reason,
        }
        if self.remediation:
            payload["remediation"] = self.remediation
        if self.evidence:
            payload["evidence"] = dict(self.evidence)
        return payload


@dataclass(frozen=True)
class GuardReport:
    """Decision emitted by ``ca9 guard``."""

    decision: str  # "allow" | "warn" | "block"
    subject: str
    intents: tuple[PackageIntent, ...] = ()
    findings: tuple[GuardFinding, ...] = ()

    @property
    def exit_code(self) -> int:
        return 1 if self.decision == "block" else 0

    def summary_reason(self) -> str:
        blocks = [f for f in self.findings if f.action == "block"]
        selected = blocks or list(self.findings)
        if not selected:
            return "Allowed by ca9 guard."
        parts = []
        for item in selected[:4]:
            text = f"[{item.code}] {item.target}: {item.reason}"
            if item.remediation:
                text += f" ({item.remediation})"
            parts.append(text)
        if len(selected) > 4:
            parts.append(f"...and {len(selected) - 4} more issue(s)")
        return "; ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GUARD_SCHEMA,
            "decision": self.decision,
            "subject": self.subject,
            "intents": [
                {
                    "ecosystem": i.ecosystem,
                    "name": i.name,
                    "version": i.version,
                    "source_kind": i.source_kind,
                    "ephemeral": i.ephemeral,
                    "pinned": i.pinned,
                    "launcher": i.launcher,
                    "custom_registries": list(i.custom_registries),
                }
                for i in self.intents
            ],
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.summary_reason(),
        }

    def to_claude_hook_json(self) -> dict[str, Any]:
        """Format output for Claude Code's ``PreToolUse`` hook protocol.

        - ``block`` -> ``permissionDecision: "deny"``
        - ``warn``  -> ``permissionDecision: "ask"`` (never auto-approve warnings!)
        - ``allow`` -> ``{}`` (defer to normal Claude Code permission flow)
        """
        if self.decision == "block":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"ca9 guard blocked: {self.summary_reason()}",
                }
            }
        if self.decision == "warn":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": f"ca9 guard warning: {self.summary_reason()}",
                }
            }
        return {}

    def to_cursor_hook_json(self) -> dict[str, Any]:
        """Format output for Cursor's ``beforeShellExecution`` / ``preToolUse`` hook protocol."""
        if self.decision == "block":
            msg = f"ca9 guard blocked: {self.summary_reason()}"
            return {
                "continue": False,
                "permission": "deny",
                "user_message": msg,
                "agent_message": msg,
            }
        if self.decision == "warn":
            msg = f"ca9 guard warning: {self.summary_reason()}"
            return {
                "continue": True,
                "permission": "ask",
                "user_message": msg,
                "agent_message": msg,
            }
        return {"continue": True, "permission": "allow"}


def evaluate_package(
    ecosystem: str,
    name: str,
    version: str | None = None,
    *,
    ephemeral: bool = False,
    pinned: bool | None = None,
    source_kind: str = "registry",
    offline: bool = False,
    min_age_hours: int = 24,
    block_new_packages: bool = True,
    strict: bool = False,
    feed_dir: Path | None = None,
    cache_dir: Path | None = None,
    internal_packages: tuple[str, ...] = (),
    private_registries: tuple[str, ...] = (),
) -> GuardReport:
    """Run fast local + registry supply-chain guardrails on a single package request."""
    intent = PackageIntent(
        ecosystem=ecosystem.strip().lower(),
        name=name.strip(),
        version=version.strip() if isinstance(version, str) and version.strip() else None,
        source_kind=source_kind,
        ephemeral=ephemeral,
        pinned=bool(version) if pinned is None else pinned,
        raw_spec=f"{name}@{version}" if version else name,
    )
    findings = _evaluate_intents(
        [intent],
        offline=offline,
        min_age_hours=min_age_hours,
        block_new_packages=block_new_packages,
        strict=strict,
        feed_dir=feed_dir,
        cache_dir=cache_dir,
        internal_packages=internal_packages,
        private_registries=private_registries,
    )
    return _build_report(intent.raw_spec, [intent], findings)


def evaluate_command(
    command: str,
    *,
    offline: bool = False,
    min_age_hours: int = 24,
    block_new_packages: bool = True,
    strict: bool = False,
    feed_dir: Path | None = None,
    cache_dir: Path | None = None,
    internal_packages: tuple[str, ...] = (),
    private_registries: tuple[str, ...] = (),
) -> GuardReport:
    """Evaluate a shell command for malicious, slopsquatted, too-new, or risky package installs."""
    intents = extract_package_intents(command)
    if not intents:
        return GuardReport(decision="allow", subject=command)
    findings = _evaluate_intents(
        intents,
        offline=offline,
        min_age_hours=min_age_hours,
        block_new_packages=block_new_packages,
        strict=strict,
        feed_dir=feed_dir,
        cache_dir=cache_dir,
        internal_packages=internal_packages,
        private_registries=private_registries,
    )
    return _build_report(command, intents, findings)


def evaluate_file_write(file_path: str, content: str, *, strict: bool = False) -> GuardReport:
    """Evaluate a proposed write to an AI agent / IDE / MCP configuration file safely."""
    rel = _agent_config_relative_path(file_path)
    if rel is None:
        return GuardReport(decision="allow", subject=file_path)

    with TemporaryDirectory(prefix="ca9-guard-cfg-") as tmp:
        tmp_root = Path(tmp).resolve()
        dest = (tmp_root / Path(*PurePosixPath(rel).parts)).resolve()
        try:
            dest.relative_to(tmp_root)
        except ValueError:
            return GuardReport(
                decision="block",
                subject=file_path,
                findings=(
                    GuardFinding(
                        action="block",
                        code="agent_config_path_traversal",
                        target=file_path,
                        reason="Target agent-config path escapes its directory via '..'.",
                    ),
                ),
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        scan = api.agent_config(tmp_root)

    findings: list[GuardFinding] = []
    for item in scan.get("findings") or ():
        signal_type = str(item.get("signal_type") or "agent_config")
        action = (
            "block"
            if (signal_type in _BLOCK_AGENT_SIGNALS or strict)
            else str(item.get("action") or "warn")
        )
        if action not in {"block", "warn"}:
            action = "warn"
        findings.append(
            GuardFinding(
                action=action,
                code=signal_type,
                target=rel,
                reason=str(item.get("reason") or item.get("title") or signal_type),
                remediation=str(item.get("remediation")) if item.get("remediation") else None,
                evidence=dict(item.get("evidence") or {}),
            )
        )

    inventory = scan.get("inventory") or {}
    for err in inventory.get("errors") or ():
        findings.append(
            GuardFinding(
                action="block" if strict else "warn",
                code="agent_config_unparseable",
                target=rel,
                reason=f"Agent/IDE config could not be parsed cleanly: {err.get('reason')}",
                remediation="Verify the complete configuration file is valid JSON/JSONC/TOML.",
            )
        )
    return _build_report(file_path, [], findings)


def evaluate_hook_event(
    event: dict[str, Any],
    *,
    offline: bool = False,
    min_age_hours: int = 24,
    block_new_packages: bool = True,
    strict: bool = False,
    feed_dir: Path | None = None,
    cache_dir: Path | None = None,
    internal_packages: tuple[str, ...] = (),
    private_registries: tuple[str, ...] = (),
) -> GuardReport:
    """Evaluate a Claude Code ``PreToolUse`` or Cursor hook JSON payload."""
    if not isinstance(event, dict):
        return GuardReport(decision="allow", subject="")

    # Cursor beforeShellExecution passes top-level {"command": "..."}
    if isinstance(event.get("command"), str) and "tool_name" not in event:
        return evaluate_command(
            event["command"],
            offline=offline,
            min_age_hours=min_age_hours,
            block_new_packages=block_new_packages,
            strict=strict,
            feed_dir=feed_dir,
            cache_dir=cache_dir,
            internal_packages=internal_packages,
            private_registries=private_registries,
        )

    tool_name = str(event.get("tool_name") or event.get("tool") or "")
    tool_input = event.get("tool_input") or event.get("input") or {}
    if not isinstance(tool_input, dict):
        return GuardReport(decision="allow", subject=tool_name)

    if tool_name in {"Bash", "bash", "Shell", "run_command", "execute_command"} or (
        "command" in tool_input and isinstance(tool_input.get("command"), str)
    ):
        command = str(tool_input.get("command") or "")
        return evaluate_command(
            command,
            offline=offline,
            min_age_hours=min_age_hours,
            block_new_packages=block_new_packages,
            strict=strict,
            feed_dir=feed_dir,
            cache_dir=cache_dir,
            internal_packages=internal_packages,
            private_registries=private_registries,
        )

    if tool_name in {"Write", "write_file", "Create", "Edit", "edit_file", "MultiEdit"}:
        file_path = str(
            tool_input.get("file_path") or tool_input.get("path") or tool_input.get("Path") or ""
        )
        if not file_path:
            return GuardReport(decision="allow", subject=tool_name)

        # Full-file Write / Create
        full_content = (
            tool_input.get("content")
            if isinstance(tool_input.get("content"), str)
            else tool_input.get("contents")
            if isinstance(tool_input.get("contents"), str)
            else tool_input.get("Content")
            if isinstance(tool_input.get("Content"), str)
            else None
        )
        if full_content is not None:
            return evaluate_file_write(file_path, full_content, strict=strict)

        # Single Edit / MultiEdit: reconstruct complete candidate file in memory
        edits = _extract_tool_edits(tool_input)
        if edits:
            candidate = _simulate_file_edits(file_path, edits)
            return evaluate_file_write(file_path, candidate, strict=strict)

    return GuardReport(decision="allow", subject=tool_name)


def _extract_tool_edits(tool_input: dict[str, Any]) -> list[tuple[str, str, bool]]:
    edits: list[tuple[str, str, bool]] = []
    raw_list = tool_input.get("edits") or tool_input.get("Edits")
    if isinstance(raw_list, list):
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            old = item.get("old_string") if "old_string" in item else item.get("Target")
            new = item.get("new_string") if "new_string" in item else item.get("Replacement")
            replace_all = bool(item.get("replace_all", False))
            if isinstance(new, str):
                edits.append((old if isinstance(old, str) else "", new, replace_all))
        return edits

    old = tool_input.get("old_string") if "old_string" in tool_input else tool_input.get("Target")
    new = (
        tool_input.get("new_string")
        if "new_string" in tool_input
        else tool_input.get("Replacement")
    )
    if isinstance(new, str):
        edits.append(
            (old if isinstance(old, str) else "", new, bool(tool_input.get("replace_all", False)))
        )
    return edits


def _simulate_file_edits(file_path: str, edits: list[tuple[str, str, bool]]) -> str:
    existing = ""
    path = Path(file_path).expanduser()
    try:
        if path.is_file():
            existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = ""

    if not existing:
        return "\n".join(new for _, new, _ in edits)

    result = existing
    for old, new, replace_all in edits:
        if old and old in result:
            result = result.replace(old, new) if replace_all else result.replace(old, new, 1)
        elif not old:
            result = f"{result}\n{new}"
    return result


def _evaluate_intents(
    intents: list[PackageIntent],
    *,
    offline: bool,
    min_age_hours: int,
    block_new_packages: bool,
    strict: bool,
    feed_dir: Path | None,
    cache_dir: Path | None,
    internal_packages: tuple[str, ...],
    private_registries: tuple[str, ...],
) -> list[GuardFinding]:
    from ca9.analyzers.supply_chain import internal_pattern_for, registry_matches

    findings: list[GuardFinding] = []
    registry_intents: list[PackageIntent] = []

    for intent in intents:
        target = f"{intent.ecosystem}:{intent.name}" + (
            f"@{intent.version}" if intent.version else ""
        )
        if intent.source_kind in {"git", "url"}:
            findings.append(
                GuardFinding(
                    action="block" if strict else "warn",
                    code=f"unverified_{intent.source_kind}_source",
                    target=target,
                    reason=(
                        f"Installing directly from {intent.source_kind} ({intent.raw_spec}) "
                        "bypasses registry malware and provenance checks."
                    ),
                    remediation="Install a pinned version from a trusted registry instead.",
                )
            )
            continue

        if intent.source_kind != "registry":
            continue

        # Flag untrusted custom registries passed on the CLI and avoid leaking private names
        uses_custom_registry = False
        for reg in intent.custom_registries:
            host = _registry_host(reg)
            if not host or host in _PUBLIC_REGISTRY_HOSTS:
                continue
            uses_custom_registry = True
            if private_registries and registry_matches(reg, private_registries):
                continue
            findings.append(
                GuardFinding(
                    action="block" if strict else "warn",
                    code="untrusted_custom_registry",
                    target=target,
                    reason=f"Command overrides package index/registry to non-public host '{host}'.",
                    remediation="Verify this registry or add it to trusted private registries.",
                    evidence={"registry": reg},
                )
            )

        if uses_custom_registry or internal_pattern_for(intent.name, internal_packages) is not None:
            continue

        registry_intents.append(intent)

        # Unpinned ephemeral execution (npx / uvx / dlx / bunx / uv run --with)
        if intent.ephemeral and not intent.pinned:
            findings.append(
                GuardFinding(
                    action="block" if strict else "warn",
                    code="unpinned_ephemeral_exec",
                    target=target,
                    reason=(
                        f"{intent.launcher} executes {intent.name} without an exact pinned version."
                    ),
                    remediation=f"Pin an exact version (e.g. {intent.name}@<version>).",
                )
            )

    if not registry_intents:
        return findings

    # Offline local feed checks: OSV malware + hourly Sentinel early warnings
    # Including unpinned-package checks so `pip install evil-py` / `npm install popular-js`
    # cannot silently bypass version-scoped malware or Sentinel alerts!
    offline_findings = _check_offline_feeds(registry_intents, feed_dir=feed_dir, strict=strict)
    findings.extend(offline_findings)

    # Lightweight real-time delta alert check (5-min ETag-cached alerts-recent.json;
    # uses cached alerts only when offline=True, never blocks on network failures).
    already_flagged = {f.target.lower() for f in offline_findings}
    recent_alerts = load_recent_alerts(offline=offline, cache_dir=cache_dir)
    if recent_alerts:
        pkg_dicts = [
            {"ecosystem": i.ecosystem, "name": i.name, "version": i.version}
            for i in registry_intents
        ]
        for hit in match_recent_alerts(pkg_dicts, recent_alerts):
            eco = hit["ecosystem"]
            name = hit["name"]
            ver = hit["alert_version"]
            target_label = f"{eco}:{name}" + ("" if hit["unpinned"] else f"@{hit['version']}")
            if (
                target_label.lower() in already_flagged
                or f"{eco}:{name}@{ver}".lower() in already_flagged
            ):
                continue
            verdict = hit["verdict"]
            sandbox_confirmed = hit["sandbox_confirmed"]
            action = "block" if (verdict == "block" or sandbox_confirmed or strict) else "warn"
            kinds_str = ", ".join(hit["kinds"][:3]) or "suspicious_release"
            prefix = (
                "Sandbox-confirmed zero-day" if sandbox_confirmed else "Real-time Sentinel alert"
            )
            reason = (
                f"{prefix}: {name}@{ver} flagged ({kinds_str})."
                if not hit["unpinned"]
                else f"{prefix}: unpinned install of {name} may pull flagged release {ver} ({kinds_str})."
            )
            findings.append(
                GuardFinding(
                    action=action,
                    code="realtime_sentinel_alert",
                    target=target_label,
                    reason=reason,
                    remediation=(f"Do not install {name}@{ver}; pin a verified earlier release."),
                    evidence=hit,
                )
            )

    # Online fast checks + brand impersonation (suppressed on established packages)
    checked_history: dict[tuple[str, str], dict[str, Any]] = {}
    for intent in registry_intents:
        target = f"{intent.ecosystem}:{intent.name}" + (
            f"@{intent.version}" if intent.version else ""
        )
        hist_key = (intent.ecosystem, intent.name.lower())
        history: dict[str, Any] | None = None

        if not offline:
            if hist_key not in checked_history:
                checked_history[hist_key] = api.package_history(
                    intent.ecosystem, intent.name, cache_dir=cache_dir
                )
            history = checked_history[hist_key]
            status = history.get("status")
            other_eco = "npm" if intent.ecosystem == "pypi" else "pypi"
            other_history: dict[str, Any] | None = None
            if status in {"missing", "new", "thin_history"} and not intent.name.startswith("@"):
                other_key = (other_eco, intent.name.lower())
                if other_key not in checked_history:
                    checked_history[other_key] = api.package_history(
                        other_eco, intent.name, cache_dir=cache_dir
                    )
                other_history = checked_history[other_key]
            cross_registry_established = (
                other_history is not None and other_history.get("status") == "established"
            )

            if status == "missing":
                reason = (
                    f"Package '{intent.name}' does not exist on {intent.ecosystem}; "
                    "installing non-existent names is a slopsquatting vector."
                )
                evidence_payload = dict(history)
                if cross_registry_established:
                    reason = (
                        f"Package '{intent.name}' does not exist on {intent.ecosystem}, "
                        f"but IS an established {other_eco} package (cross-registry "
                        "hallucination / slopsquatting vector)."
                    )
                    evidence_payload["cross_registry_established"] = other_eco
                findings.append(
                    GuardFinding(
                        action="block",
                        code="hallucinated_or_missing_package",
                        target=target,
                        reason=reason,
                        remediation="Double-check the exact package name on the registry.",
                        evidence=evidence_payload,
                    )
                )
                continue
            if status == "new":
                findings.append(
                    GuardFinding(
                        action="block" if (block_new_packages or strict) else "warn",
                        code="brand_new_package",
                        target=target,
                        reason=str(
                            history.get("reason")
                            or f"{intent.name} was published very recently (slopsquatting risk)."
                        ),
                        remediation=(
                            "Verify the package author and source repo before installing a "
                            "brand-new package."
                        ),
                        evidence=history,
                    )
                )
            elif status == "thin_history":
                findings.append(
                    GuardFinding(
                        action="block" if strict else "warn",
                        code="thin_package_history",
                        target=target,
                        reason=str(
                            history.get("reason")
                            or f"{intent.name} has very little release history."
                        ),
                        remediation="Verify the package publisher and repository before installing.",
                        evidence=history,
                    )
                )

            if status in {"new", "thin_history"}:
                if cross_registry_established:
                    findings.append(
                        GuardFinding(
                            action="block",
                            code="cross_registry_slopsquat",
                            target=target,
                            reason=(
                                f"'{intent.name}' is {status.replace('_', ' ')} on "
                                f"{intent.ecosystem} while an established {other_eco} package "
                                "shares the exact same name (cross-registry slopsquatting)."
                            ),
                            remediation=(
                                f"Verify you did not confuse the {other_eco} package "
                                f"'{intent.name}' with an untrusted {intent.ecosystem} squatter."
                            ),
                            evidence={
                                "ecosystem_status": status,
                                "other_ecosystem": other_eco,
                                "other_status": "established",
                            },
                        )
                    )

                conflated = detect_package_conflation(intent.ecosystem, intent.name)
                if conflated is not None:
                    findings.append(
                        GuardFinding(
                            action="block",
                            code="package_name_conflation",
                            target=target,
                            reason=(
                                f"Unestablished package '{intent.name}' conflates multiple "
                                f"popular {intent.ecosystem} libraries ({', '.join(conflated)}), "
                                "a high-frequency LLM slopsquatting pattern."
                            ),
                            remediation=(
                                "Install the official individual packages or verify the publisher."
                            ),
                            evidence={
                                "ecosystem_status": status,
                                "conflated_libraries": list(conflated),
                            },
                        )
                    )

                source_url = history.get("source_url")
                if isinstance(source_url, str) and source_url:
                    mismatch = _verify_github_source_repo(intent.ecosystem, intent.name, source_url)
                    if mismatch is not None:
                        findings.append(
                            GuardFinding(
                                action="block",
                                code="spoofed_source_repository",
                                target=target,
                                reason=(
                                    f"Claimed source repository ({source_url}) declares "
                                    f"'{mismatch['declared_name']}' in {mismatch['manifest']}, "
                                    f"not '{intent.name}' (spoofed package metadata)."
                                ),
                                remediation=(
                                    "Do not install packages whose claimed source repository "
                                    "belongs to a different project."
                                ),
                                evidence=mismatch,
                            )
                        )

            # For unpinned installs, check whether the latest release was published inside cooldown
            if not intent.version and min_age_hours > 0:
                latest_age = _hours_since(history.get("latest_published_at"))
                if latest_age is not None and latest_age < min_age_hours:
                    findings.append(
                        GuardFinding(
                            action="block",
                            code="latest_release_too_new",
                            target=target,
                            reason=(
                                f"Unpinned install of {intent.name} would pull a release "
                                f"published {latest_age:.1f}h ago (under {min_age_hours}h cooldown)."
                            ),
                            remediation="Pin an older stable version explicitly.",
                            evidence={
                                "latest_published_at": history.get("latest_published_at"),
                                "age_hours": round(latest_age, 2),
                                "min_age_hours": min_age_hours,
                            },
                        )
                    )

        # AI brand impersonation check — never hard-block verified established packages
        if not _is_established_brand_allowlisted(intent.ecosystem, intent.name) and not (
            history is not None and history.get("status") == "established"
        ):
            imp = impersonation.check(intent.ecosystem, intent.name)
            if imp is not None:
                findings.append(
                    GuardFinding(
                        action="block",
                        code="brand_impersonation",
                        target=target,
                        reason=(
                            f"Package name impersonates vendor '{imp['vendor']}' "
                            f"({imp['reason']}: matched '{imp['matched']}')."
                        ),
                        remediation=(
                            f"Verify the official package namespace ({imp['expected']})."
                            if imp.get("expected")
                            else "Verify the official vendor package name."
                        ),
                        evidence=imp,
                    )
                )

        if not offline and intent.version and min_age_hours > 0:
            age = api.check_release_age(
                intent.ecosystem,
                intent.name,
                intent.version,
                min_hours=min_age_hours,
                cache_dir=cache_dir,
            )
            if age.get("status") == "too_new":
                suggested = age.get("suggested_version")
                remediation = (
                    f"Pin older release {intent.name}=={suggested}"
                    if intent.ecosystem == "pypi" and suggested
                    else f"Pin older release {intent.name}@{suggested}"
                    if suggested
                    else f"Wait until the release is at least {min_age_hours}h old."
                )
                findings.append(
                    GuardFinding(
                        action="block",
                        code="release_too_new",
                        target=target,
                        reason=str(
                            age.get("reason")
                            or f"{intent.name} {intent.version} is younger than {min_age_hours}h."
                        ),
                        remediation=remediation,
                        evidence=age,
                    )
                )

    return findings


def _check_offline_feeds(
    intents: list[PackageIntent],
    *,
    feed_dir: Path | None,
    strict: bool,
) -> list[GuardFinding]:
    from ca9.package_feed import (
        FeedError,
        _dataset_name,
        _load_dataset,
        _normalize_package_name,
        load_current_snapshot,
        lookup_malware,
    )

    findings: list[GuardFinding] = []
    pkg_dicts = [{"ecosystem": i.ecosystem, "name": i.name, "version": i.version} for i in intents]

    matched_malware_names: set[tuple[str, str]] = set()
    try:
        for hit in api.malware_matches(pkg_dicts, feed_dir=feed_dir):
            ver = hit.get("version")
            eco = str(hit.get("ecosystem") or "")
            name = str(hit.get("name") or "")
            matched_malware_names.add((eco, name.lower()))
            target = f"{eco}:{name}" + (f"@{ver}" if ver else "")
            findings.append(
                GuardFinding(
                    action="block",
                    code="known_malware",
                    target=target,
                    reason=str(hit.get("reason") or hit.get("title") or "Known malicious package"),
                    remediation="Do not install this package.",
                    evidence=dict(hit.get("evidence") or {}),
                )
            )
    except api.FeedUnavailable:
        return findings

    # Also check unpinned intents against version-scoped malware & Sentinel entries in snapshot
    try:
        snapshot = load_current_snapshot(cache_dir=feed_dir)
    except FeedError:
        return findings

    for intent in intents:
        eco = intent.ecosystem
        if intent.version:
            # Pinned Sentinel check per ecosystem (so missing dataset in one eco doesn't break the other)
            dataset = _dataset_name(eco, "suspicious")
            if dataset in snapshot.content_hashes:
                try:
                    for hit in api.suspicious_matches(
                        [{"ecosystem": eco, "name": intent.name, "version": intent.version}],
                        feed_dir=feed_dir,
                    ):
                        target = f"{eco}:{intent.name}@{intent.version}"
                        action = "block" if hit.get("action") == "block" or strict else "warn"
                        findings.append(
                            GuardFinding(
                                action=action,
                                code="sentinel_suspicious_release",
                                target=target,
                                reason=str(
                                    hit.get("reason")
                                    or hit.get("title")
                                    or "Flagged by ca9 sentinel"
                                ),
                                remediation="Inspect the release diff or pin the previous stable version.",
                                evidence=dict(hit.get("evidence") or {}),
                            )
                        )
                except api.FeedUnavailable:
                    pass
            continue

        # Unpinned intent: surface version-scoped malware & Sentinel alerts for this package
        if (eco, intent.name.lower()) not in matched_malware_names:
            raw_mal = lookup_malware(eco, intent.name, version=None, snapshot=snapshot)
            mal_versions = sorted(
                {str(entry["version"]) for entry in raw_mal if entry.get("version")}
            )
            if mal_versions:
                findings.append(
                    GuardFinding(
                        action="block",
                        code="known_malware_versions",
                        target=f"{eco}:{intent.name}",
                        reason=(
                            f"Unpinned install of {intent.name} risks installing known malicious "
                            f"version(s): {', '.join(mal_versions[:5])}."
                        ),
                        remediation="Pin a verified clean version explicitly.",
                        evidence={"malicious_versions": mal_versions[:10]},
                    )
                )

        dataset = _dataset_name(eco, "suspicious")
        if dataset in snapshot.content_hashes:
            loaded = _load_dataset(snapshot, dataset)
            norm = _normalize_package_name(eco, intent.name)
            entries = loaded.by_name.get(norm, ())
            if entries:
                flagged_vers = sorted(
                    {str(e.get("version") or "") for e in entries if e.get("version")}
                )
                has_block = any(str(e.get("verdict") or "") == "block" for e in entries)
                findings.append(
                    GuardFinding(
                        action="block" if (has_block or strict) else "warn",
                        code="sentinel_suspicious_release",
                        target=f"{eco}:{intent.name}",
                        reason=(
                            f"Unpinned install of {intent.name} risks pulling sentinel-flagged "
                            f"release(s): {', '.join(flagged_vers[:5])}."
                        ),
                        remediation="Pin a known-good earlier release explicitly.",
                        evidence={"flagged_versions": flagged_vers[:10]},
                    )
                )

    return findings


def _is_established_brand_allowlisted(ecosystem: str, name: str) -> bool:
    allowed = _ESTABLISHED_ECOSYSTEM_BRAND_ALLOWLIST.get(ecosystem.lower(), frozenset())
    normalized = name.strip().lower().replace("_", "-")
    return normalized in allowed


def _hours_since(iso_timestamp: object) -> float | None:
    if not isinstance(iso_timestamp, str) or not iso_timestamp.strip():
        return None
    try:
        dt = datetime.fromisoformat(iso_timestamp.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - dt.astimezone(timezone.utc)
        return max(0.0, delta.total_seconds() / 3600.0)
    except ValueError:
        return None


def _registry_host(url: str) -> str:
    raw = url.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    return (parsed.hostname or "").lower()


def _agent_config_relative_path(raw_path: str) -> str | None:
    normalized = raw_path.replace("\\", "/")
    parts = [part for part in PurePosixPath(normalized).parts if part not in {"", "/"}]
    if not parts or ".." in parts:
        return None
    filename = parts[-1]
    lower_filename = filename.lower()
    for idx, part in enumerate(parts[:-1]):
        if part.lower() in _AGENT_CONFIG_DIRS:
            # Canonicalize the matched config dir and final filename to lowercase so
            # case-insensitive filesystems (macOS/Windows) cannot evade scanning.
            tail = [part.lower(), *parts[idx + 1 : -1], lower_filename]
            return "/".join(tail)
    if lower_filename in _AGENT_CONFIG_FILES or lower_filename.endswith(".code-workspace"):
        return lower_filename
    return None


def _build_report(
    subject: str,
    intents: list[PackageIntent],
    findings: list[GuardFinding],
) -> GuardReport:
    if any(f.action == "block" for f in findings):
        decision = "block"
    elif findings:
        decision = "warn"
    else:
        decision = "allow"
    return GuardReport(
        decision=decision,
        subject=subject,
        intents=tuple(intents),
        findings=tuple(findings),
    )
