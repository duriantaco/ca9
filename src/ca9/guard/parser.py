"""Quote-aware shell command parser extracting npm and PyPI package install/exec intents."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement

from ca9 import api
from ca9.agent_config.commands import basename as _cmd_basename

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_EXACT_NPM_VER_RE = re.compile(r"^[v=]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_SUBSHELL_RE = re.compile(r"\$\(([^()]+)\)|`([^`]+)`")
_WIN_PATH_TOKEN_RE = re.compile(
    r"""'[^']*'|"[^"]*"|(?P<winpath>(?:[A-Za-z]:|\.\.?)(?:\\[^\s"'&|;()]+)+|[^\s"'&|;()\\]+(?:\\[^\s"'&|;()\\]+)+\.(?:exe|cmd|bat|ps1|py)\b)""",
    re.IGNORECASE,
)
_SHELL_SEPARATORS = frozenset({"&&", "||", ";", "|", "&", "\n"})
_PUBLIC_REGISTRY_HOSTS = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
    }
)

_WRAPPER_FLAGS_WITH_VALUE = frozenset(
    {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chdir", "--unset"}
)

_PIP_FLAGS_WITH_VALUE = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--root",
        "--prefix",
        "--src",
        "--cache-dir",
        "--log",
        "--proxy",
        "--retries",
        "--timeout",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--python",
        "--only-binary",
        "--no-binary",
        "--config-settings",
    }
)

_UV_FLAGS_WITH_VALUE = frozenset(
    {
        "--group",
        "--extra",
        "--optional",
        "--python",
        "-p",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--default-index",
        "--index",
        "--find-links",
        "-f",
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "--directory",
        "--project",
        "--exclude-newer",
        "--rev",
        "--tag",
        "--branch",
        "--script",
        "--from",
        "--with",
        "-w",
        "--with-editable",
        "--with-requirements",
    }
)

_NPM_FLAGS_WITH_VALUE = frozenset(
    {
        "--registry",
        "--prefix",
        "--workspace",
        "-w",
        "--tag",
        "--cache",
        "--userconfig",
        "--globalconfig",
        "--before",
        "--min-release-age",
        "--loglevel",
        "-C",
        "--dir",
        "--filter",
    }
)

_REGISTRY_VALUE_FLAGS = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "--default-index",
        "--index",
        "-f",
        "--find-links",
        "--registry",
    }
)

_MAX_RECURSION = 4


@dataclass(frozen=True)
class PackageIntent:
    """One package installation or ephemeral execution extracted from a command."""

    ecosystem: str  # "npm" | "pypi"
    name: str
    version: str | None = None
    source_kind: str = "registry"  # "registry" | "git" | "url" | "local"
    ephemeral: bool = False
    pinned: bool = False
    raw_spec: str = ""
    launcher: str = ""
    custom_registries: tuple[str, ...] = ()


def extract_package_intents(command: str, *, _depth: int = 0) -> list[PackageIntent]:
    """Extract all npm/PyPI package install or ephemeral execution intents from a shell command."""
    if not isinstance(command, str) or not command.strip() or _depth > _MAX_RECURSION:
        return []

    intents: list[PackageIntent] = []

    # Extract commands embedded in $(...) or `...` command substitutions
    for match in _SUBSHELL_RE.finditer(command):
        inner = match.group(1) or match.group(2) or ""
        if inner.strip():
            intents.extend(extract_package_intents(inner, _depth=_depth + 1))

    for tokens in _split_shell_commands(command):
        cleaned = _strip_grouping(tokens)
        if not cleaned:
            continue
        cleaned = _strip_wrappers(cleaned)
        if not cleaned:
            continue
        intents.extend(_parse_segment(cleaned, _depth=_depth))
    return intents


def _normalize_windows_paths(command: str) -> str:
    """Convert unquoted Windows path separators to ``/`` before POSIX shlex."""

    def _replace(match: re.Match[str]) -> str:
        winpath = match.group("winpath")
        if winpath is None:
            return match.group(0)
        return winpath.replace("\\", "/")

    return _WIN_PATH_TOKEN_RE.sub(_replace, command)


def _split_shell_commands(command: str) -> list[list[str]]:
    """Quote-aware command splitter separating on &&, ||, ;, |, &, and newlines outside quotes."""
    normalized = _normalize_windows_paths(command)
    try:
        lexer = shlex.shlex(normalized, posix=True, punctuation_chars=";&|\n()")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        raw_tokens = list(lexer)
    except ValueError:
        raw_tokens = normalized.split()

    segments: list[list[str]] = []
    current: list[str] = []
    for tok in raw_tokens:
        if tok in _SHELL_SEPARATORS or (tok and all(ch in ";&|\n" for ch in tok)):
            if current:
                segments.append(current)
                current = []
            continue
        if tok in {"(", ")", "{", "}"}:
            if current:
                segments.append(current)
                current = []
            continue
        current.append(tok)
    if current:
        segments.append(current)
    return segments


def _strip_grouping(tokens: list[str]) -> list[str]:
    result = list(tokens)
    while result and result[0] in {"(", "{", "!"}:
        result.pop(0)
    while result and result[-1] in {")", "}"}:
        result.pop()
    return result


def _strip_wrappers(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = _normalize_exe(tok)
        if base in {"sudo", "env", "command", "exec", "time", "nohup"}:
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                if "=" not in flag and flag in _WRAPPER_FLAGS_WITH_VALUE and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            continue
        break
    return tokens[idx:]


def _normalize_exe(raw: str) -> str:
    name = _cmd_basename(raw).lower()
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def _parse_segment(tokens: list[str], *, _depth: int) -> list[PackageIntent]:
    exe = _normalize_exe(tokens[0])
    rest = tokens[1:]

    # 0. Unwrap shell -c / cmd /c wrappers
    nested = _extract_shell_c_command(exe, rest)
    if nested is not None:
        return extract_package_intents(nested, _depth=_depth + 1)

    # 1. Check ephemeral MCP / tool launchers
    if exe in {"npx", "pnpx", "bunx", "uvx"}:
        return _parse_ephemeral_launch(tokens)
    if exe in {"npm", "pnpm", "yarn", "bun", "uv", "pipx"} and _is_ephemeral_subcommand(exe, rest):
        return _parse_ephemeral_launch(tokens)

    # 2. python / python3 / py -m pip|uv|pipx ...
    if exe.startswith("python") or exe == "py":
        mod_call = _unwrap_python_module(rest)
        if mod_call is not None:
            mod, mod_args = mod_call
            if mod in {"pip", "pip.__main__"}:
                return _parse_pip_install(mod_args, launcher="python -m pip")
            if mod in {"uv", "uv.__main__"}:
                return _parse_uv_command(mod_args)
            if mod in {"pipx", "pipx.__main__"}:
                return _parse_pipx_command(mod_args)
        return []

    # 3. pip / pip3 / pip3.12
    if exe == "pip" or exe.startswith("pip3"):
        return _parse_pip_install(rest, launcher=exe)

    # 4. uv add / uv pip install / uv run --with / uv tool install
    if exe == "uv":
        return _parse_uv_command(rest)

    # 5. pipx install / run
    if exe == "pipx":
        return _parse_pipx_command(rest)

    # 6. poetry add / pipenv install
    if exe == "poetry":
        return _parse_poetry_add(rest)
    if exe == "pipenv":
        return _parse_pipenv_install(rest)

    # 7. npm / pnpm / yarn / bun install / add / create / init
    if exe in {"npm", "pnpm", "yarn", "bun"}:
        return _parse_js_install(exe, rest)

    return []


def _extract_shell_c_command(exe: str, rest: list[str]) -> str | None:
    if exe in {"sh", "bash", "zsh", "dash", "ksh", "ash"}:
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--":
                break
            if tok.startswith("-") and "c" in tok[1:] and not tok.startswith("--"):
                if idx + 1 < len(rest):
                    return rest[idx + 1]
                return None
            if tok.startswith("-"):
                idx += 1
                continue
            break
    if exe == "cmd":
        for idx, tok in enumerate(rest):
            if tok.lower() in {"/c", "/k"} and idx + 1 < len(rest):
                return " ".join(rest[idx + 1 :])
    return None


def _skip_leading_flags(args: list[str], flags_with_value: frozenset[str]) -> list[str]:
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok == "--":
            return args[idx + 1 :]
        if "=" not in tok and tok in flags_with_value and idx + 1 < len(args):
            idx += 2
        else:
            idx += 1
    return args[idx:]


def _is_ephemeral_subcommand(exe: str, rest: list[str]) -> bool:
    flags = _UV_FLAGS_WITH_VALUE if exe == "uv" else _NPM_FLAGS_WITH_VALUE | _PIP_FLAGS_WITH_VALUE
    tail = _skip_leading_flags(rest, flags)
    if not tail:
        return False
    sub = tail[0].lower()
    if exe == "npm" and sub in {"exec", "x", "init", "create"}:
        return True
    if exe in {"pnpm", "yarn"} and sub == "dlx":
        return True
    if exe == "bun" and sub == "x":
        return True
    if exe == "pipx" and sub == "run":
        return True
    if exe == "uv" and sub == "tool":
        sub_tail = _skip_leading_flags(tail[1:], _UV_FLAGS_WITH_VALUE)
        return bool(sub_tail and sub_tail[0].lower() == "run")
    return False


def _parse_ephemeral_launch(tokens: list[str]) -> list[PackageIntent]:
    exe = _normalize_exe(tokens[0])
    rest = tokens[1:]
    registries = _extract_registries(rest)

    # Handle `npm create <pkg>` / `npm init <pkg>` explicitly (mcp_launch doesn't map create/init)
    if exe == "npm":
        tail = _skip_leading_flags(rest, _NPM_FLAGS_WITH_VALUE)
        if tail and tail[0].lower() in {"create", "init"}:
            specs = _collect_positional_specs(tail[1:], _NPM_FLAGS_WITH_VALUE)
            if specs:
                raw = specs[0]
                pkg_spec = _expand_npm_create_name(raw)
                intent = _parse_npm_spec(
                    pkg_spec, launcher=f"npm {tail[0].lower()}", registries=registries
                )
                return [
                    PackageIntent(
                        ecosystem=intent.ecosystem,
                        name=intent.name,
                        version=intent.version,
                        source_kind=intent.source_kind,
                        ephemeral=True,
                        pinned=intent.pinned,
                        raw_spec=raw,
                        launcher=intent.launcher,
                        custom_registries=intent.custom_registries,
                    )
                ]
            return []

    # Strip leading flags before subcommand so mcp_launch sees clean `[exe, subcmd, ...]`
    normalized_tokens = _normalize_ephemeral_tokens(exe, rest)
    parsed = api.parse_mcp_server(normalized_tokens[0], normalized_tokens[1:])
    if not parsed:
        return []
    eco = parsed.get("ecosystem")
    if eco not in {"npm", "pypi"}:
        return []
    parsed_indexes = tuple(str(i) for i in (parsed.get("indexes") or ()))
    all_registries = tuple(dict.fromkeys((*registries, *parsed_indexes)))

    intents: list[PackageIntent] = []
    pkg = parsed.get("package")
    if isinstance(pkg, str) and pkg:
        source = str(parsed.get("source") or "registry")
        version = parsed.get("version")
        ver_str = str(version) if isinstance(version, str) and version else None
        if ver_str and ver_str.lower().startswith(("git+", "http://", "https://", "git://")):
            source = "git" if "git" in ver_str.lower() else "url"
            ver_str = None
        intents.append(
            PackageIntent(
                ecosystem=eco,
                name=pkg,
                version=ver_str,
                source_kind=source if source in {"registry", "git", "url", "local"} else "registry",
                ephemeral=True,
                pinned=bool(parsed.get("pinned")) and source == "registry",
                raw_spec=str(parsed.get("spec") or pkg),
                launcher=str(parsed.get("launcher") or exe),
                custom_registries=all_registries,
            )
        )
    for extra in parsed.get("extra_packages") or ():
        if not isinstance(extra, dict):
            continue
        extra_name = extra.get("package")
        if not isinstance(extra_name, str) or not extra_name:
            continue
        extra_ver = extra.get("version")
        extra_ver_str = str(extra_ver) if isinstance(extra_ver, str) and extra_ver else None
        extra_src = str(extra.get("source") or "registry")
        if extra_ver_str and extra_ver_str.lower().startswith(
            ("git+", "http://", "https://", "git://")
        ):
            extra_src = "git" if "git" in extra_ver_str.lower() else "url"
            extra_ver_str = None
        intents.append(
            PackageIntent(
                ecosystem=eco,
                name=extra_name,
                version=extra_ver_str,
                source_kind=(
                    extra_src if extra_src in {"registry", "git", "url", "local"} else "registry"
                ),
                ephemeral=True,
                pinned=bool(extra.get("pinned")) and extra_src == "registry",
                raw_spec=extra_name,
                launcher=str(parsed.get("launcher") or exe),
                custom_registries=all_registries,
            )
        )
    return intents


def _normalize_ephemeral_tokens(exe: str, rest: list[str]) -> list[str]:
    if exe in {"npx", "pnpx", "bunx", "uvx"}:
        return [exe, *rest]
    flags = _UV_FLAGS_WITH_VALUE if exe == "uv" else _NPM_FLAGS_WITH_VALUE | _PIP_FLAGS_WITH_VALUE
    tail = _skip_leading_flags(rest, flags)
    if not tail:
        return [exe, *rest]
    if exe == "uv" and tail[0].lower() == "tool":
        sub_tail = _skip_leading_flags(tail[1:], _UV_FLAGS_WITH_VALUE)
        return [exe, "tool", *sub_tail]
    return [exe, *tail]


def _expand_npm_create_name(spec: str) -> str:
    if spec.startswith("@"):
        if "/" in spec:
            scope, rest = spec.split("/", 1)
            return f"{scope}/create-{rest}"
        return f"{spec}/create"
    if spec.startswith(("create-", "git+", "http://", "https://")):
        return spec
    return f"create-{spec}"


def _unwrap_python_module(args: list[str]) -> tuple[str, list[str]] | None:
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "-m" and idx + 1 < len(args):
            return args[idx + 1].lower(), args[idx + 2 :]
        if tok.startswith("-m") and len(tok) > 2:
            return tok[2:].lower(), args[idx + 1 :]
        if tok in {"-W", "-X"} and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return None
    return None


def _extract_registries(args: list[str]) -> tuple[str, ...]:
    found: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            break
        if "=" in tok:
            flag, _, value = tok.partition("=")
            if flag in _REGISTRY_VALUE_FLAGS and value.strip():
                found.append(value.strip())
            idx += 1
            continue
        if tok in _REGISTRY_VALUE_FLAGS and idx + 1 < len(args):
            val = args[idx + 1].strip()
            if val:
                found.append(val)
            idx += 2
            continue
        idx += 1
    return tuple(dict.fromkeys(found))


def _extract_flag_values(args: list[str], target_flags: frozenset[str]) -> list[str]:
    values: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            break
        if "=" in tok:
            flag, _, val = tok.partition("=")
            if flag in target_flags and val.strip():
                values.append(val.strip())
            idx += 1
            continue
        if tok in target_flags and idx + 1 < len(args):
            val = args[idx + 1].strip()
            if val:
                values.append(val)
            idx += 2
            continue
        idx += 1
    return values


def _parse_pip_install(args: list[str], *, launcher: str) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, _PIP_FLAGS_WITH_VALUE)
    if not tail or tail[0].lower() != "install":
        return []
    install_args = tail[1:]
    registries = _extract_registries(args)

    intents: list[PackageIntent] = []
    # Capture remote requirements (-r https://...) and remote/git editables (-e git+...)
    for req_target in _extract_flag_values(install_args, frozenset({"-r", "--requirement"})):
        if req_target.lower().startswith(("http://", "https://")):
            intents.append(
                PackageIntent(
                    ecosystem="pypi",
                    name=req_target,
                    source_kind="url",
                    raw_spec=req_target,
                    launcher=launcher,
                    custom_registries=registries,
                )
            )
    for editable in _extract_flag_values(install_args, frozenset({"-e", "--editable"})):
        if _is_pkg_spec(editable):
            intents.append(_parse_pypi_spec(editable, launcher=launcher, registries=registries))

    specs = _collect_positional_specs(
        install_args, _PIP_FLAGS_WITH_VALUE | frozenset({"-e", "--editable"})
    )
    for spec in specs:
        if _is_pkg_spec(spec):
            intents.append(_parse_pypi_spec(spec, launcher=launcher, registries=registries))
    return intents


def _parse_uv_command(args: list[str]) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, _UV_FLAGS_WITH_VALUE)
    if not tail:
        return []
    sub = tail[0].lower()
    registries = _extract_registries(args)

    if sub == "add":
        specs = _collect_positional_specs(tail[1:], _UV_FLAGS_WITH_VALUE)
        return [
            _parse_pypi_spec(spec, launcher="uv add", registries=registries)
            for spec in specs
            if _is_pkg_spec(spec)
        ]

    if sub == "pip":
        pip_tail = _skip_leading_flags(tail[1:], _UV_FLAGS_WITH_VALUE | _PIP_FLAGS_WITH_VALUE)
        if pip_tail and pip_tail[0].lower() == "install":
            return _parse_pip_install(pip_tail, launcher="uv pip install")
        return []

    if sub == "tool":
        tool_tail = _skip_leading_flags(tail[1:], _UV_FLAGS_WITH_VALUE)
        if tool_tail and tool_tail[0].lower() == "install":
            install_args = tool_tail[1:]
            intents: list[PackageIntent] = []
            for from_spec in _extract_flag_values(install_args, frozenset({"--from"})):
                if _is_pkg_spec(from_spec):
                    intents.append(
                        _parse_pypi_spec(
                            from_spec, launcher="uv tool install", registries=registries
                        )
                    )
            for with_spec in _extract_flag_values(install_args, frozenset({"--with", "-w"})):
                if _is_pkg_spec(with_spec):
                    intents.append(
                        _parse_pypi_spec(
                            with_spec, launcher="uv tool install", registries=registries
                        )
                    )
            specs = _collect_positional_specs(install_args, _UV_FLAGS_WITH_VALUE)
            for spec in specs:
                if _is_pkg_spec(spec):
                    intents.append(
                        _parse_pypi_spec(spec, launcher="uv tool install", registries=registries)
                    )
            return intents
        return []

    if sub == "run":
        with_specs = _extract_flag_values(tail[1:], frozenset({"--with", "-w"}))
        return [
            PackageIntent(
                ecosystem=intent.ecosystem,
                name=intent.name,
                version=intent.version,
                source_kind=intent.source_kind,
                ephemeral=True,
                pinned=intent.pinned,
                raw_spec=intent.raw_spec,
                launcher="uv run --with",
                custom_registries=registries,
            )
            for spec in with_specs
            if _is_pkg_spec(spec)
            for intent in (_parse_pypi_spec(spec, launcher="uv run --with", registries=registries),)
        ]

    return []


def _parse_pipx_command(args: list[str]) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, _PIP_FLAGS_WITH_VALUE)
    if not tail:
        return []
    sub = tail[0].lower()
    if sub == "run":
        return _parse_ephemeral_launch(["pipx", *tail])
    if sub != "install":
        return []
    registries = _extract_registries(args)
    specs = _collect_positional_specs(tail[1:], _PIP_FLAGS_WITH_VALUE)
    return [
        _parse_pypi_spec(spec, launcher="pipx install", registries=registries)
        for spec in specs
        if _is_pkg_spec(spec)
    ]


def _parse_poetry_add(args: list[str]) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, frozenset({"--directory", "-C", "--project"}))
    if not tail or tail[0].lower() != "add":
        return []
    registries = _extract_registries(args)
    specs = _collect_positional_specs(
        tail[1:],
        frozenset({"-G", "--group", "--source", "--extras", "-E", "--python", "--platform"}),
    )
    return [
        _parse_pypi_spec(spec, launcher="poetry add", registries=registries)
        for spec in specs
        if _is_pkg_spec(spec)
    ]


def _parse_pipenv_install(args: list[str]) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, frozenset({"--python"}))
    if not tail or tail[0].lower() != "install":
        return []
    registries = _extract_registries(args)
    specs = _collect_positional_specs(
        tail[1:],
        _PIP_FLAGS_WITH_VALUE | frozenset({"--categories", "--pypi-mirror"}),
    )
    return [
        _parse_pypi_spec(spec, launcher="pipenv install", registries=registries)
        for spec in specs
        if _is_pkg_spec(spec)
    ]


def _parse_js_install(exe: str, args: list[str]) -> list[PackageIntent]:
    tail = _skip_leading_flags(args, _NPM_FLAGS_WITH_VALUE)
    if not tail:
        return []
    sub = tail[0].lower()
    if exe == "npm" and sub not in {"install", "i", "add", "in", "ins", "inst", "insta", "instal"}:
        return []
    if exe in {"pnpm", "yarn", "bun"} and sub not in {"add", "install", "i"}:
        return []
    registries = _extract_registries(args)
    specs = _collect_positional_specs(tail[1:], _NPM_FLAGS_WITH_VALUE)
    return [
        _parse_npm_spec(spec, launcher=f"{exe} {sub}", registries=registries)
        for spec in specs
        if _is_pkg_spec(spec)
    ]


def _collect_positional_specs(args: list[str], flags_with_value: frozenset[str]) -> list[str]:
    specs: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            specs.extend(args[idx + 1 :])
            break
        if tok.startswith("-"):
            if "=" not in tok and tok in flags_with_value and idx + 1 < len(args):
                idx += 2
            else:
                idx += 1
            continue
        specs.append(tok)
        idx += 1
    return specs


def _is_pkg_spec(spec: str) -> bool:
    stripped = spec.strip()
    if not stripped:
        return False
    return not (stripped in {".", ".."} or stripped.startswith((".[", "./", "../", "/")))


def _parse_pypi_spec(
    spec: str,
    *,
    launcher: str,
    registries: tuple[str, ...] = (),
) -> PackageIntent:
    stripped = spec.strip()
    lower = stripped.lower()
    if lower.startswith(("git+", "git://", "hg+", "svn+", "bzr+")):
        return PackageIntent(
            ecosystem="pypi",
            name=stripped,
            source_kind="git",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    if lower.startswith(("http://", "https://")):
        return PackageIntent(
            ecosystem="pypi",
            name=stripped,
            source_kind="url",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    try:
        req = Requirement(stripped)
    except InvalidRequirement:
        name = re.split(r"[<>=!~;\[\s]", stripped, maxsplit=1)[0].strip()
        return PackageIntent(
            ecosystem="pypi",
            name=name or stripped,
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    if req.url:
        kind = "git" if req.url.lower().startswith(("git+", "git://")) else "url"
        return PackageIntent(
            ecosystem="pypi",
            name=req.name,
            source_kind=kind,
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    exact_version: str | None = None
    for spec_item in req.specifier:
        if spec_item.operator in {"==", "==="} and "*" not in spec_item.version:
            exact_version = spec_item.version
            break
    return PackageIntent(
        ecosystem="pypi",
        name=req.name,
        version=exact_version,
        source_kind="registry",
        pinned=exact_version is not None,
        raw_spec=stripped,
        launcher=launcher,
        custom_registries=registries,
    )


def _parse_npm_spec(
    spec: str,
    *,
    launcher: str,
    registries: tuple[str, ...] = (),
) -> PackageIntent:
    stripped = spec.strip()
    lower = stripped.lower()
    if lower.startswith(("git+", "git://", "github:", "gist:", "gitlab:", "bitbucket:")):
        return PackageIntent(
            ecosystem="npm",
            name=stripped,
            source_kind="git",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    if lower.startswith(("http://", "https://")):
        return PackageIntent(
            ecosystem="npm",
            name=stripped,
            source_kind="url",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )
    if lower.startswith(("file:", "link:")):
        return PackageIntent(
            ecosystem="npm",
            name=stripped,
            source_kind="local",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )

    # Handle `npm:<real>@<ver>` or `<alias>@npm:<real>@<ver>`
    candidate = stripped
    if candidate.startswith("npm:"):
        candidate = candidate[4:]
    elif "@npm:" in candidate:
        _, _, candidate = candidate.partition("@npm:")

    name = candidate
    version: str | None = None
    if candidate.startswith("@"):
        slash = candidate.find("/")
        if slash != -1 and "@" in candidate[slash + 1 :]:
            idx = candidate.find("@", slash + 1)
            name = candidate[:idx]
            version = candidate[idx + 1 :] or None
    elif "@" in candidate:
        name, version = candidate.split("@", 1)
        version = version or None

    # Catch `pkg@git+https://...` or `pkg@https://...`
    if version:
        v_lower = version.lower()
        if v_lower.startswith(("git+", "git://", "github:", "gist:", "gitlab:", "bitbucket:")):
            return PackageIntent(
                ecosystem="npm",
                name=name or stripped,
                source_kind="git",
                raw_spec=stripped,
                launcher=launcher,
                custom_registries=registries,
            )
        if v_lower.startswith(("http://", "https://")):
            return PackageIntent(
                ecosystem="npm",
                name=name or stripped,
                source_kind="url",
                raw_spec=stripped,
                launcher=launcher,
                custom_registries=registries,
            )
        if v_lower.startswith(("file:", "link:")):
            return PackageIntent(
                ecosystem="npm",
                name=name or stripped,
                source_kind="local",
                raw_spec=stripped,
                launcher=launcher,
                custom_registries=registries,
            )

    # Handle GitHub shorthand `user/repo` (not scoped `@scope/pkg`)
    if not name.startswith("@") and "/" in name:
        return PackageIntent(
            ecosystem="npm",
            name=stripped,
            source_kind="git",
            raw_spec=stripped,
            launcher=launcher,
            custom_registries=registries,
        )

    exact = bool(version and _EXACT_NPM_VER_RE.match(version))
    return PackageIntent(
        ecosystem="npm",
        name=name,
        version=version if exact else None,
        source_kind="registry",
        pinned=exact,
        raw_spec=stripped,
        launcher=launcher,
        custom_registries=registries,
    )
