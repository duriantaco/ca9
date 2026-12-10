"""Reversible, backup-first hook installers for Claude Code and Cursor."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ca9.agent_config import jsonc

CA9_HOOK_COMMAND = "ca9 guard hook"
CA9_CURSOR_HOOK_COMMAND = "ca9 guard hook --client cursor"
_CA9_HOOK_CMD_RE = re.compile(r"(?:^|[/\\])ca9(?:\.exe)?\s+guard\s+hook(?:\s|$)")


@dataclass(frozen=True)
class AgentHookSetupResult:
    client: str
    action: str  # "installed" | "already_installed" | "removed" | "not_installed"
    settings_path: str
    backup_path: str | None = None
    command: str = CA9_HOOK_COMMAND

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "ca9.agent_hook_setup.v1",
            "client": self.client,
            "action": self.action,
            "settings_path": self.settings_path,
            "backup_path": self.backup_path,
            "command": self.command,
        }


def claude_hook_entry(command: str = CA9_HOOK_COMMAND) -> dict[str, Any]:
    return {
        "matcher": "Bash|Write|Edit|MultiEdit",
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ],
    }


def cursor_hook_entry(command: str = CA9_CURSOR_HOOK_COMMAND) -> dict[str, Any]:
    return {"command": command}


def default_claude_settings_path(scope: str = "user", repo_root: Path | None = None) -> Path:
    if scope == "project":
        root = (repo_root or Path.cwd()).resolve()
        return root / ".claude" / "settings.local.json"
    return Path.home() / ".claude" / "settings.json"


def default_cursor_hooks_path(scope: str = "project", repo_root: Path | None = None) -> Path:
    if scope == "user":
        return Path.home() / ".cursor" / "hooks.json"
    root = (repo_root or Path.cwd()).resolve()
    return root / ".cursor" / "hooks.json"


def claude_setup_snippet(command: str = CA9_HOOK_COMMAND) -> str:
    payload = {"hooks": {"PreToolUse": [claude_hook_entry(command)]}}
    return json.dumps(payload, indent=2) + "\n"


def cursor_setup_snippet(command: str = CA9_CURSOR_HOOK_COMMAND) -> str:
    payload = {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [cursor_hook_entry(command)],
            "preToolUse": [cursor_hook_entry(command)],
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def install_claude_hook(
    settings_path: Path,
    *,
    command: str = CA9_HOOK_COMMAND,
) -> AgentHookSetupResult:
    target = settings_path.expanduser()
    data = _load_json_or_jsonc(target)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{target}: 'hooks' must be a JSON object")
    pre_tool = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre_tool, list):
        raise ValueError(f"{target}: 'hooks.PreToolUse' must be a JSON array")

    if any(_has_ca9_claude_hook(item) for item in pre_tool):
        return AgentHookSetupResult(
            client="claude",
            action="already_installed",
            settings_path=str(target),
            backup_path=None,
            command=command,
        )

    backup = _backup_if_exists(target)
    pre_tool.append(claude_hook_entry(command))
    _write_json_atomic(target, data)
    return AgentHookSetupResult(
        client="claude",
        action="installed",
        settings_path=str(target),
        backup_path=str(backup) if backup else None,
        command=command,
    )


def teardown_claude_hook(settings_path: Path) -> AgentHookSetupResult:
    target = settings_path.expanduser()
    if not target.is_file():
        return AgentHookSetupResult(
            client="claude",
            action="not_installed",
            settings_path=str(target),
        )
    data = _load_json_or_jsonc(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse"), list):
        return AgentHookSetupResult(
            client="claude",
            action="not_installed",
            settings_path=str(target),
        )

    changed = False
    cleaned: list[Any] = []
    for entry in hooks["PreToolUse"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
            cleaned.append(entry)
            continue
        inner_before = entry["hooks"]
        inner_after = [h for h in inner_before if not _is_ca9_inner_hook(h)]
        if len(inner_after) != len(inner_before):
            changed = True
            if inner_after:
                updated_entry = dict(entry)
                updated_entry["hooks"] = inner_after
                cleaned.append(updated_entry)
        else:
            cleaned.append(entry)

    if not changed:
        return AgentHookSetupResult(
            client="claude",
            action="not_installed",
            settings_path=str(target),
        )
    backup = _backup_if_exists(target)
    hooks["PreToolUse"] = cleaned
    _write_json_atomic(target, data)
    return AgentHookSetupResult(
        client="claude",
        action="removed",
        settings_path=str(target),
        backup_path=str(backup) if backup else None,
    )


def install_cursor_hook(
    hooks_path: Path,
    *,
    command: str = CA9_CURSOR_HOOK_COMMAND,
) -> AgentHookSetupResult:
    target = hooks_path.expanduser()
    data = _load_json_or_jsonc(target)
    data.setdefault("version", 1)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{target}: 'hooks' must be a JSON object")

    modified = False
    for event_name in ("beforeShellExecution", "preToolUse"):
        event_hooks = hooks.setdefault(event_name, [])
        if not isinstance(event_hooks, list):
            raise ValueError(f"{target}: 'hooks.{event_name}' must be a JSON array")
        if not any(_is_ca9_cursor_entry(item) for item in event_hooks):
            event_hooks.append(cursor_hook_entry(command))
            modified = True

    if not modified:
        return AgentHookSetupResult(
            client="cursor",
            action="already_installed",
            settings_path=str(target),
            backup_path=None,
            command=command,
        )

    backup = _backup_if_exists(target)
    _write_json_atomic(target, data)
    return AgentHookSetupResult(
        client="cursor",
        action="installed",
        settings_path=str(target),
        backup_path=str(backup) if backup else None,
        command=command,
    )


def teardown_cursor_hook(hooks_path: Path) -> AgentHookSetupResult:
    target = hooks_path.expanduser()
    if not target.is_file():
        return AgentHookSetupResult(
            client="cursor",
            action="not_installed",
            settings_path=str(target),
        )
    data = _load_json_or_jsonc(target)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return AgentHookSetupResult(
            client="cursor",
            action="not_installed",
            settings_path=str(target),
        )
    changed = False
    for event_name in ("beforeShellExecution", "preToolUse"):
        event_hooks = hooks.get(event_name)
        if not isinstance(event_hooks, list):
            continue
        after = [item for item in event_hooks if not _is_ca9_cursor_entry(item)]
        if len(after) != len(event_hooks):
            hooks[event_name] = after
            changed = True

    if not changed:
        return AgentHookSetupResult(
            client="cursor",
            action="not_installed",
            settings_path=str(target),
        )
    backup = _backup_if_exists(target)
    _write_json_atomic(target, data)
    return AgentHookSetupResult(
        client="cursor",
        action="removed",
        settings_path=str(target),
        backup_path=str(backup) if backup else None,
    )


def _is_ca9_hook_command(command: object) -> bool:
    return isinstance(command, str) and bool(_CA9_HOOK_CMD_RE.search(command.strip()))


def _is_ca9_inner_hook(item: object) -> bool:
    return isinstance(item, dict) and _is_ca9_hook_command(item.get("command"))


def _has_ca9_claude_hook(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    inner = entry.get("hooks")
    return isinstance(inner, list) and any(_is_ca9_inner_hook(item) for item in inner)


def _is_ca9_cursor_entry(entry: object) -> bool:
    return isinstance(entry, dict) and _is_ca9_hook_command(entry.get("command"))


def _to_plain_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _to_plain_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_plain_json(item) for item in value]
    return value


def _load_json_or_jsonc(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        try:
            doc = jsonc.parse(raw)
            parsed = _to_plain_json(doc.value)
        except jsonc.JsoncError as exc:
            raise ValueError(f"{path}: invalid JSON/JSONC ({exc})") from None
    if not isinstance(parsed, dict):
        raise ValueError(f"{path}: top-level JSON value must be an object")
    return parsed


def _backup_if_exists(path: Path) -> Path | None:
    if not path.is_file():
        return None
    real = path.resolve() if path.is_symlink() else path
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = real.with_name(f"{real.name}.ca9-backup-{stamp}")
    counter = 1
    while backup.exists():
        backup = real.with_name(f"{real.name}.ca9-backup-{stamp}-{counter}")
        counter += 1
    shutil.copy2(real, backup)
    return backup


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    real = path.resolve() if path.is_symlink() else path
    real.parent.mkdir(parents=True, exist_ok=True)
    mode = real.stat().st_mode & 0o777 if real.exists() else None
    fd, tmp_name = tempfile.mkstemp(prefix=f".{real.name}.ca9-", dir=str(real.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        if mode is not None:
            os.chmod(tmp_path, mode)
        tmp_path.replace(real)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
