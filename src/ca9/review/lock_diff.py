"""Multi-ecosystem lockfile and manifest snapshot extraction for PR supply-chain diffs."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]


SUPPORTED_LOCK_FILENAMES = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
    }
)

_REQUIREMENTS_GLOB_RE = re.compile(r"^requirements(?:[-_.][A-Za-z0-9._-]+)?\.txt$", re.IGNORECASE)
_HASH_RE = re.compile(r"--hash(?:=|\s+)(sha(?:256|384|512):[0-9a-fA-F]+)")
_INLINE_COMMENT_RE = re.compile(r"(?:^|\s)#.*$")
_YARN_KEY_RE = re.compile(r'^"?(@?[^@\s",]+?)@')
_YARN_NPM_ALIAS_RE = re.compile(r"@npm:(@?[^@\s\",]+?)(?:@|$)")
_NON_REGISTRY_PREFIXES = (
    "http://",
    "https://",
    "git+",
    "git://",
    "file:",
    "link:",
    "jsr:",
    "workspace:",
)


@dataclass(frozen=True)
class LockedPackage:
    """Single resolved package occurrence extracted from a lockfile or requirements file."""

    ecosystem: str
    name: str
    version: str
    path: str
    integrity: str | None = None
    resolved: str | None = None
    registry: str | None = None
    extra_digest: str | None = None  # e.g. Yarn Berry zip checksum (not npm SRI)

    @property
    def normalized_name(self) -> str:
        if self.ecosystem == "npm":
            return self.name.strip().lower()
        return str(canonicalize_name(self.name))

    @property
    def pin_signature(self) -> tuple[str | None, str | None, str | None, str | None]:
        return (self.integrity, self.resolved, self.registry, self.extra_digest)


def is_supported_dependency_file(rel_path: str) -> bool:
    """Return True if ``rel_path`` is a lockfile or pinned requirements file we diff."""
    posix = PurePosixPath(rel_path)
    name = posix.name
    if name in SUPPORTED_LOCK_FILENAMES:
        return True
    if _REQUIREMENTS_GLOB_RE.match(name):
        return True
    # Common Python convention: requirements/prod.txt, requirements/dev.txt
    return (
        len(posix.parts) >= 2
        and posix.parts[-2].lower() == "requirements"
        and posix.suffix.lower() == ".txt"
    )


def parse_dependency_file(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    """Parse exact package versions from supported npm/PyPI lockfiles and requirements."""
    posix = PurePosixPath(rel_path)
    name = posix.name
    if name == "package-lock.json":
        return _parse_package_lock(rel_path, raw_text)
    if name == "pnpm-lock.yaml":
        return _parse_pnpm_lock(rel_path, raw_text)
    if name == "yarn.lock":
        return _parse_yarn_lock(rel_path, raw_text)
    if name == "uv.lock":
        return _parse_uv_lock(rel_path, raw_text)
    if name == "poetry.lock":
        return _parse_poetry_lock(rel_path, raw_text)
    if name == "Pipfile.lock":
        return _parse_pipfile_lock(rel_path, raw_text)
    if is_supported_dependency_file(rel_path):
        return _parse_requirements(rel_path, raw_text)
    return [], []


def diff_locked_packages(
    base_packages: Iterable[LockedPackage],
    head_packages: Iterable[LockedPackage],
) -> list[dict[str, Any]]:
    """Convert base/head lockfile snapshots into ``api.review_upgrades`` input pairs.

    Groups per lockfile path and tracks every distinct occurrence pin tuple so that:
    - monorepo lockfiles never shadow or emit false cross-lockfile alerts,
    - nested duplicate versions (e.g. ``node_modules/a/node_modules/pkg``) cannot
      be shadowed by a clean top-level occurrence,
    - stripped ``integrity`` values on kept versions are flagged explicitly.
    """
    base_by_pkg: dict[tuple[str, str, str], dict[str, list[LockedPackage]]] = {}
    head_by_pkg: dict[tuple[str, str, str], dict[str, list[LockedPackage]]] = {}

    for pkg in base_packages:
        key = (pkg.path, pkg.ecosystem, pkg.normalized_name)
        base_by_pkg.setdefault(key, {}).setdefault(pkg.version, []).append(pkg)
    for pkg in head_packages:
        key = (pkg.path, pkg.ecosystem, pkg.normalized_name)
        head_by_pkg.setdefault(key, {}).setdefault(pkg.version, []).append(pkg)

    pairs: list[dict[str, Any]] = []
    for key in sorted(head_by_pkg):
        head_versions = head_by_pkg[key]
        base_versions = base_by_pkg.get(key, {})

        removed = sorted(set(base_versions) - set(head_versions))
        added = sorted(set(head_versions) - set(base_versions))
        kept = sorted(set(base_versions) & set(head_versions))

        for new_version in added:
            seen_pins: set[tuple[str | None, str | None, str | None, str | None]] = set()
            for head_pkg in head_versions[new_version]:
                if head_pkg.pin_signature in seen_pins:
                    continue
                seen_pins.add(head_pkg.pin_signature)
                if removed:
                    old_version = _pick_reference_version(head_pkg.ecosystem, removed)
                    pair: dict[str, Any] = {
                        "ecosystem": head_pkg.ecosystem,
                        "name": head_pkg.name,
                        "old": old_version,
                        "new": new_version,
                        "lockfile": head_pkg.path,
                    }
                elif kept:
                    old_version = _pick_reference_version(head_pkg.ecosystem, kept)
                    pair = {
                        "ecosystem": head_pkg.ecosystem,
                        "name": head_pkg.name,
                        "old": old_version,
                        "new": new_version,
                        "lockfile": head_pkg.path,
                    }
                else:
                    pair = {
                        "ecosystem": head_pkg.ecosystem,
                        "name": head_pkg.name,
                        "old": None,
                        "new": new_version,
                        "added": True,
                        "lockfile": head_pkg.path,
                    }
                _attach_lock_metadata(pair, head_pkg)
                pairs.append(pair)

        for version in kept:
            base_list = base_versions[version]
            head_list = head_versions[version]
            base_pins = {pkg.pin_signature for pkg in base_list}
            base_had_integrity = any(pkg.integrity is not None for pkg in base_list)
            seen_head_pins: set[tuple[str | None, str | None, str | None, str | None]] = set()

            for head_pkg in head_list:
                sig = head_pkg.pin_signature
                if sig in base_pins or sig in seen_head_pins:
                    continue
                seen_head_pins.add(sig)
                integrity_removed = base_had_integrity and head_pkg.integrity is None
                if (
                    head_pkg.integrity is not None
                    or head_pkg.resolved is not None
                    or head_pkg.extra_digest is not None
                    or integrity_removed
                ):
                    pair = {
                        "ecosystem": head_pkg.ecosystem,
                        "name": head_pkg.name,
                        "old": version,
                        "new": version,
                        "lockfile": head_pkg.path,
                    }
                    if integrity_removed:
                        pair["integrity_removed"] = True
                    _attach_lock_metadata(pair, head_pkg)
                    pairs.append(pair)

    return pairs


def _attach_lock_metadata(pair: dict[str, Any], pkg: LockedPackage) -> None:
    if pkg.integrity:
        pair["integrity"] = pkg.integrity
    if pkg.resolved:
        pair["resolved"] = pkg.resolved
    if pkg.registry:
        pair["registry"] = pkg.registry


def _pick_reference_version(ecosystem: str, versions: list[str]) -> str:
    from ca9.version_order import version_key

    ranked: list[tuple[Any, str]] = []
    unparsed: list[str] = []
    for version in versions:
        parsed = version_key(ecosystem, version)
        if parsed is None:
            unparsed.append(version)
        else:
            ranked.append((parsed, version))
    if ranked:
        ranked.sort(key=lambda item: item[0])
        return ranked[-1][1]
    return sorted(unparsed)[-1]


def _parse_package_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [], [f"{rel_path}: invalid JSON ({exc})"]
    if not isinstance(data, dict):
        return [], [f"{rel_path}: expected JSON object"]

    results: list[LockedPackage] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for lock_path, entry in packages.items():
            if not lock_path or not isinstance(entry, dict):
                continue
            # Require node_modules/ so local monorepo workspace targets are never treated as public npm pkgs
            if "node_modules/" not in str(lock_path):
                continue
            if entry.get("link") is True or entry.get("inBundle") is True:
                continue
            version = entry.get("version")
            if not isinstance(version, str) or not version.strip():
                continue
            resolved_raw = entry.get("resolved")
            resolved = (
                resolved_raw.strip()
                if isinstance(resolved_raw, str) and resolved_raw.strip()
                else None
            )
            if resolved and resolved.lower().startswith(("git+", "git://", "file:", "link:")):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                name = _npm_name_from_lock_path(str(lock_path))
            if not name:
                continue
            integrity = entry.get("integrity")
            results.append(
                LockedPackage(
                    ecosystem="npm",
                    name=name.strip(),
                    version=version.strip(),
                    path=rel_path,
                    integrity=integrity.strip()
                    if isinstance(integrity, str) and integrity
                    else None,
                    resolved=resolved,
                )
            )
        return results, []

    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        _walk_npm_v1_dependencies(dependencies, rel_path, results)
    return results, []


def _walk_npm_v1_dependencies(
    deps: dict[str, Any],
    rel_path: str,
    out: list[LockedPackage],
) -> None:
    for name, entry in deps.items():
        if not isinstance(entry, dict):
            continue
        if entry.get("bundled") is True:
            continue
        version = entry.get("version")
        if isinstance(version, str) and version.strip():
            ver_clean = version.strip()
            pkg_name = str(name).strip()
            if ver_clean.startswith("npm:") and "@" in ver_clean[4:]:
                real_name, real_ver = ver_clean[4:].rsplit("@", 1)
                if real_name and real_ver:
                    pkg_name = real_name
                    ver_clean = real_ver
            if not ver_clean.lower().startswith(_NON_REGISTRY_PREFIXES):
                resolved = entry.get("resolved")
                integrity = entry.get("integrity")
                out.append(
                    LockedPackage(
                        ecosystem="npm",
                        name=pkg_name,
                        version=ver_clean,
                        path=rel_path,
                        integrity=(
                            integrity.strip() if isinstance(integrity, str) and integrity else None
                        ),
                        resolved=(
                            resolved.strip() if isinstance(resolved, str) and resolved else None
                        ),
                    )
                )
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            _walk_npm_v1_dependencies(nested, rel_path, out)


def _npm_name_from_lock_path(lock_path: str) -> str | None:
    marker = "node_modules/"
    if marker not in lock_path:
        return None
    tail = lock_path.rsplit(marker, 1)[-1].strip("/")
    return tail or None


def _parse_pnpm_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        import yaml
    except ImportError:
        return [], [f"{rel_path}: PyYAML is required to parse pnpm-lock.yaml"]

    results: list[LockedPackage] = []
    try:
        # pnpm can store package-manager and workspace dependencies in separate documents.
        for document in yaml.safe_load_all(raw_text):
            if not isinstance(document, dict):
                return [], [f"{rel_path}: expected a YAML mapping"]
            packages = document.get("packages", {})
            if not isinstance(packages, dict):
                return [], [f"{rel_path}: expected a packages mapping"]
            results.extend(_pnpm_locked_packages(rel_path, packages))
    except yaml.YAMLError as exc:
        return [], [f"{rel_path}: invalid YAML ({exc})"]
    return results, []


def _pnpm_locked_packages(rel_path: str, packages: dict[Any, Any]) -> list[LockedPackage]:
    results: list[LockedPackage] = []
    for key, entry in packages.items():
        if not isinstance(key, str):
            continue
        integrity: str | None = None
        resolved: str | None = None
        if isinstance(entry, dict):
            res = entry.get("resolution")
            if isinstance(res, dict):
                if res.get("type") in {"directory", "git"}:
                    continue
                if isinstance(res.get("integrity"), str):
                    integrity = res["integrity"].strip() or None
                if isinstance(res.get("tarball"), str):
                    resolved = res["tarball"].strip() or None
        parsed = _parse_pnpm_package_key(key)
        if parsed is None:
            continue
        name, version = parsed
        results.append(
            LockedPackage(
                ecosystem="npm",
                name=name,
                version=version,
                path=rel_path,
                integrity=integrity,
                resolved=resolved,
            )
        )
    return results


def _parse_pnpm_package_key(raw_key: str) -> tuple[str, str] | None:
    key = raw_key.strip().strip("'\"")
    if key.startswith("/"):
        key = key[1:]
    if not key:
        return None
    lower = key.lower()
    if lower.startswith(_NON_REGISTRY_PREFIXES):
        return None

    # pnpm v6/v9 `@`-form: `@scope/pkg@1.2.3(...)` or `pkg@1.2.3_peer@1.0.0`
    search_start = 1 if key.startswith("@") else 0
    if "@" in key[search_start:]:
        at_idx = key.find("@", search_start)
        name = key[:at_idx]
        rest = key[at_idx + 1 :]
        if not name or not rest:
            return None
        if rest.lower().startswith(_NON_REGISTRY_PREFIXES):
            return None
        # Strip peer-dependency suffixes ONLY from the version segment, never the package name
        version = rest.split("(", 1)[0].split("_", 1)[0].strip()
        if not version or "/" in version:
            return None
        return name, version

    # Legacy pnpm v5 `/`-form: `@scope/pkg/1.2.3_peer` or `pkg/1.2.3_peer`
    parts = key.split("/")
    if key.startswith("@") and len(parts) >= 3:
        name = f"{parts[0]}/{parts[1]}"
        version = parts[2].split("(", 1)[0].split("_", 1)[0].strip()
        return (name, version) if version else None
    if not key.startswith("@") and len(parts) >= 2:
        name = parts[0]
        version = parts[1].split("(", 1)[0].split("_", 1)[0].strip()
        return (name, version) if version else None
    return None


def _parse_yarn_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    if "__metadata:" in raw_text[:1024]:
        return _parse_yarn_berry(rel_path, raw_text)
    return _parse_yarn_classic(rel_path, raw_text)


def _parse_yarn_berry(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        import yaml
    except ImportError:
        return [], [f"{rel_path}: PyYAML is required to parse Yarn Berry yarn.lock"]
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return [], [f"{rel_path}: invalid Yarn Berry YAML ({exc})"]
    if not isinstance(data, dict):
        return [], []

    results: list[LockedPackage] = []
    for key, entry in data.items():
        if key == "__metadata" or not isinstance(entry, dict):
            continue
        resolution = str(entry.get("resolution") or "")
        raw_version = entry.get("version")
        if raw_version is None or isinstance(raw_version, bool):
            continue
        version = str(raw_version).strip()
        if not version:
            continue
        if any(
            proto in resolution
            for proto in ("@workspace:", "@portal:", "@link:", "@file:", "@exec:", "@github:")
        ):
            continue
        name = _yarn_name_from_resolution(resolution) or _yarn_name_from_header(str(key))
        if not name:
            continue
        checksum = entry.get("checksum")
        # Yarn Berry checksum is a zip cache digest, not npm tarball SRI integrity.
        results.append(
            LockedPackage(
                ecosystem="npm",
                name=name,
                version=version,
                path=rel_path,
                extra_digest=checksum.strip() if isinstance(checksum, str) and checksum else None,
            )
        )
    return results, []


def _yarn_name_from_resolution(resolution: str) -> str | None:
    if not resolution:
        return None
    for marker in ("@npm:", "@patch:", "@https:", "@git:"):
        idx = resolution.find(marker)
        if idx > 0:
            return resolution[:idx].strip()
    return None


def _yarn_name_from_header(header: str) -> str | None:
    first = header.split(",", 1)[0].strip().strip('"').strip("'")
    alias = _YARN_NPM_ALIAS_RE.search(first)
    if alias:
        return alias.group(1)
    match = _YARN_KEY_RE.match(first)
    if not match:
        return None
    return match.group(1)


def _parse_yarn_classic(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    results: list[LockedPackage] = []
    current_name: str | None = None
    current_version: str | None = None
    current_resolved: str | None = None
    current_integrity: str | None = None
    in_subblock = False

    def flush() -> None:
        if current_name and current_version:
            results.append(
                LockedPackage(
                    ecosystem="npm",
                    name=current_name,
                    version=current_version,
                    path=rel_path,
                    integrity=current_integrity,
                    resolved=current_resolved,
                )
            )

    for raw_line in raw_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            flush()
            current_name = _yarn_name_from_header(raw_line.rstrip(":"))
            current_version = None
            current_resolved = None
            current_integrity = None
            in_subblock = False
            continue
        stripped = raw_line.strip()
        if indent <= 2:
            in_subblock = stripped.endswith(":")
            if in_subblock:
                continue
            if stripped.startswith("version "):
                current_version = stripped.split(" ", 1)[1].strip().strip('"').strip("'")
            elif stripped.startswith("resolved "):
                current_resolved = stripped.split(" ", 1)[1].strip().strip('"').strip("'")
            elif stripped.startswith("integrity "):
                current_integrity = stripped.split(" ", 1)[1].strip().strip('"').strip("'")
    flush()
    return results, []


def _parse_uv_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        data = tomllib.loads(raw_text)
    except Exception as exc:
        return [], [f"{rel_path}: invalid TOML ({exc})"]

    packages = data.get("package")
    if not isinstance(packages, list):
        return [], []

    results: list[LockedPackage] = []
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        if isinstance(source, dict) and any(
            key in source for key in ("virtual", "editable", "directory", "path", "git", "url")
        ):
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        name = name.strip()
        version = version.strip()
        if not name or not version:
            continue
        registry: str | None = None
        if isinstance(source, dict) and isinstance(source.get("registry"), str):
            registry = source["registry"].strip() or None
        integrity = _uv_entry_hashes(entry)
        results.append(
            LockedPackage(
                ecosystem="pypi",
                name=name,
                version=version,
                path=rel_path,
                integrity=integrity,
                registry=registry,
            )
        )
    return results, []


def _uv_entry_hashes(entry: dict[str, Any]) -> str | None:
    hashes: list[str] = []
    sdist = entry.get("sdist")
    if isinstance(sdist, dict) and isinstance(sdist.get("hash"), str) and sdist["hash"].strip():
        hashes.append(sdist["hash"].strip())
    wheels = entry.get("wheels")
    if isinstance(wheels, list):
        for wheel in wheels:
            if (
                isinstance(wheel, dict)
                and isinstance(wheel.get("hash"), str)
                and wheel["hash"].strip()
            ):
                hashes.append(wheel["hash"].strip())
    unique = sorted(set(hashes))
    return " ".join(unique) if unique else None


def _parse_poetry_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        data = tomllib.loads(raw_text)
    except Exception as exc:
        return [], [f"{rel_path}: invalid TOML ({exc})"]

    packages = data.get("package")
    if not isinstance(packages, list):
        return [], []

    metadata = data.get("metadata")
    v1_files = metadata.get("files") if isinstance(metadata, dict) else None

    results: list[LockedPackage] = []
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        if isinstance(source, dict) and source.get("type") in {"directory", "file", "git", "url"}:
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        name = name.strip()
        version = version.strip()
        if not name or not version:
            continue
        registry: str | None = None
        if (
            isinstance(source, dict)
            and source.get("type") == "legacy"
            and isinstance(source.get("url"), str)
        ):
            registry = source["url"].strip() or None
        hashes: list[str] = []
        files = entry.get("files")
        if isinstance(files, list):
            for item in files:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("hash"), str)
                    and item["hash"].strip()
                ):
                    hashes.append(item["hash"].strip())
        elif isinstance(v1_files, dict):
            legacy = v1_files.get(name) or v1_files.get(name.lower())
            if isinstance(legacy, list):
                for item in legacy:
                    if (
                        isinstance(item, dict)
                        and isinstance(item.get("hash"), str)
                        and item["hash"].strip()
                    ):
                        hashes.append(item["hash"].strip())
        unique = sorted(set(hashes))
        results.append(
            LockedPackage(
                ecosystem="pypi",
                name=name,
                version=version,
                path=rel_path,
                integrity=" ".join(unique) if unique else None,
                registry=registry,
            )
        )
    return results, []


def _parse_pipfile_lock(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [], [f"{rel_path}: invalid JSON ({exc})"]
    if not isinstance(data, dict):
        return [], []

    results: list[LockedPackage] = []
    for section_name in ("default", "develop"):
        section = data.get(section_name)
        if not isinstance(section, dict):
            continue
        for name, entry in section.items():
            if not isinstance(entry, dict):
                continue
            raw_ver = entry.get("version")
            if not isinstance(raw_ver, str) or not raw_ver.startswith("=="):
                continue
            version = raw_ver[2:].strip()
            if not version:
                continue
            raw_hashes = entry.get("hashes")
            hashes = sorted(
                {
                    item.strip()
                    for item in (raw_hashes if isinstance(raw_hashes, list) else ())
                    if isinstance(item, str) and item.strip()
                }
            )
            results.append(
                LockedPackage(
                    ecosystem="pypi",
                    name=str(name).strip(),
                    version=version,
                    path=rel_path,
                    integrity=" ".join(hashes) if hashes else None,
                )
            )
    return results, []


def _parse_requirements(rel_path: str, raw_text: str) -> tuple[list[LockedPackage], list[str]]:
    results: list[LockedPackage] = []
    warnings: list[str] = []
    joined_lines: list[str] = []
    buffer = ""
    for raw_line in raw_text.splitlines():
        stripped_raw = raw_line.strip()
        if not stripped_raw or stripped_raw.startswith("#"):
            # Do not flush an active `\` continuation across blank/comment lines
            if not buffer:
                continue
            if stripped_raw.startswith("#"):
                continue
        line = _INLINE_COMMENT_RE.sub("", raw_line).strip()
        if not line:
            if buffer:
                joined_lines.append(buffer)
                buffer = ""
            continue
        if line.endswith("\\"):
            buffer = f"{buffer} {line[:-1].strip()}".strip()
        else:
            joined_lines.append(f"{buffer} {line}".strip())
            buffer = ""
    if buffer:
        joined_lines.append(buffer)

    index_url: str | None = None
    for line in joined_lines:
        if line.startswith(("-i ", "--index-url ", "--index-url=")):
            val = line.split("=", 1)[1] if "=" in line else line.split(None, 1)[1]
            index_url = val.strip() or None
            continue
        if line.startswith(("--extra-index-url", "--find-links", "-f ")):
            warnings.append(f"{rel_path}: extra index or find-links option present ({line[:80]})")
            continue
        if line.startswith(("git+", "git://", "http://", "https://")):
            warnings.append(
                f"{rel_path}: direct URL or Git dependency cannot be diffed as registry version ({line[:80]})"
            )
            continue
        if line.startswith(("-", ".", "/")):
            continue
        hashes = sorted(set(_HASH_RE.findall(line)))
        cleaned = _HASH_RE.sub("", line).strip()
        cleaned = re.split(r"\s+--[A-Za-z]", cleaned, maxsplit=1)[0].strip()
        if not cleaned:
            continue
        try:
            req = Requirement(cleaned)
        except InvalidRequirement:
            continue
        if req.url:
            warnings.append(
                f"{rel_path}: direct URL/Git dependency for {req.name} cannot be diffed as registry version"
            )
            continue
        exact_version = _extract_exact_pin(req)
        if not exact_version:
            continue
        results.append(
            LockedPackage(
                ecosystem="pypi",
                name=req.name,
                version=exact_version,
                path=rel_path,
                integrity=" ".join(hashes) if hashes else None,
                registry=index_url,
            )
        )
    return results, warnings


def _extract_exact_pin(req: Requirement) -> str | None:
    for spec in req.specifier:
        if spec.operator in {"==", "==="} and "*" not in spec.version:
            return spec.version
    return None


def diff_repo_dependency_files(
    base_root: Path,
    head_root: Path,
    rel_paths: Iterable[str],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Compare readable dependency files and report gaps in the comparison."""
    pairs: list[dict[str, Any]] = []
    issues: list[str] = []
    for rel_path in sorted(set(rel_paths)):
        if not is_supported_dependency_file(rel_path):
            continue
        base_path = base_root / rel_path
        head_path = head_root / rel_path
        try:
            base_data = base_path.read_bytes() if base_path.is_file() else None
            head_data = head_path.read_bytes() if head_path.is_file() else None
            if base_data == head_data:
                continue
            base_packages, base_warnings = (
                parse_dependency_file(rel_path, base_data.decode("utf-8"))
                if base_data is not None
                else ([], [])
            )
            head_packages, head_warnings = (
                parse_dependency_file(rel_path, head_data.decode("utf-8"))
                if head_data is not None
                else ([], [])
            )
        except (OSError, UnicodeDecodeError) as exc:
            issues.append(f"{rel_path}: unreadable dependency file ({exc})")
            continue

        if PurePosixPath(rel_path).name in SUPPORTED_LOCK_FILENAMES and (
            base_warnings or head_warnings
        ):
            # A failed lockfile parse leaves no reliable inventory for this path.
            issues.extend(base_warnings)
            issues.extend(head_warnings)
            continue

        # Requirements warnings describe individual sources; the resolved pins still compare.
        prior_warnings = set(base_warnings)
        issues.extend(warning for warning in head_warnings if warning not in prior_warnings)
        pairs.extend(diff_locked_packages(base_packages, head_packages))
    return pairs, issues
