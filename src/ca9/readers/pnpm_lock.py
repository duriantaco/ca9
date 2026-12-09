from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from ca9.core.models import (
    Artifact,
    DependencyEdge,
    Inventory,
    Package,
    SourceEvidence,
    SourceInput,
)
from ca9.readers.package_lock import _registry_from_resolved
from ca9.version_order import npm_semver_key

READER_NAME = "pnpm-lock.yaml"
_PACKAGE_NAME = re.compile(r"(?:@[A-Za-z0-9_.~-]+/)?[A-Za-z0-9_.~-]+")
_URL_IN_REF = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s()]+")
_DEPENDENCY_FIELDS = (
    ("dependencies", ""),
    ("devDependencies", "dev"),
    ("optionalDependencies", "optional"),
    ("packageManagerDependencies", "package-manager"),
    ("configDependencies", "config"),
)


def read_pnpm_lock(repo_path: Path) -> Inventory:
    """Read a pnpm v9 lockfile, including the separate package-manager document."""
    lock_path = repo_path / READER_NAME
    source = SourceEvidence(source=READER_NAME, path=str(lock_path), reader=READER_NAME)
    root = repo_path.resolve()
    documents, warnings = _read_documents(lock_path, root)
    packages: list[Package] = []
    edges: list[DependencyEdge] = []
    for index, document in enumerate(documents):
        section = "bootstrap" if len(documents) == 2 and index == 0 else "project"
        if not isinstance(document, dict):
            warnings.append(f"{READER_NAME} {section} document is not a mapping")
            continue
        version = _text(document.get("lockfileVersion")) or "missing"
        if not re.fullmatch(r"9(?:\.\d+)?", version):
            warnings.append(f"{READER_NAME} {section} lockfileVersion {version} is unsupported")
            continue
        found_packages, found_edges = _read_document(document, section, source, root, warnings)
        packages.extend(found_packages)
        edges.extend(found_edges)

    return Inventory(
        repo_path=str(repo_path),
        source_inputs=(SourceInput(kind="lockfile", path=str(lock_path), source=READER_NAME),),
        packages=tuple(sorted(packages, key=lambda package: package.key)),
        dependency_edges=tuple(edges),
        warnings=tuple(dict.fromkeys(warnings)),
        metadata={"reader": READER_NAME},
    )


def _read_documents(lock_path: Path, root: Path) -> tuple[list[Any], list[str]]:
    try:
        import yaml
    except ImportError:
        return [], [f"PyYAML is required to read {READER_NAME}"]
    try:
        path = lock_path.resolve(strict=True)
        if not path.is_relative_to(root) or not path.is_file():
            return [], [f"{READER_NAME} must be a regular file inside the repository"]
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, RuntimeError, UnicodeError) as exc:
        return [], [f"cannot read {READER_NAME}: {type(exc).__name__}"]

    class LockfileLoader(yaml.BaseLoader):
        def construct_mapping(self, node, deep=False):
            result = super().construct_mapping(node, deep=deep)
            if len(result) != len(node.value):
                raise yaml.YAMLError("duplicate lockfile mapping key")
            return result

    try:
        # Read scalar text without PyYAML's YAML 1.1 bool/date coercion. Names
        # such as `on` and `no` are valid npm dependency keys.
        documents = list(yaml.load_all(raw, Loader=LockfileLoader))
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        return [], [f"cannot parse {READER_NAME}: {type(exc).__name__}"]
    if len(documents) not in (1, 2):
        return [], [f"{READER_NAME} must contain one or two YAML documents"]
    return documents, []


def _read_document(
    document: dict[str, Any],
    section: str,
    source: SourceEvidence,
    root: Path,
    warnings: list[str],
) -> tuple[list[Package], list[DependencyEdge]]:
    context = f"{READER_NAME} {section}"
    raw_packages = _mapping(document, "packages", context, warnings)
    snapshots = _mapping(document, "snapshots", context, warnings)
    importers = _mapping(document, "importers", context, warnings)
    settings = _mapping(document, "settings", context, warnings)
    integrity_target = settings.get("integrityTarget", "tgz")
    if integrity_target != "tgz":
        warnings.append(f"{context} artifact hashes use an unsupported integrity target")

    workspaces: dict[str, Package] = {}
    workspace_paths: set[str] = set()
    if section == "project":
        for importer in importers:
            if _relative_path(".", importer) != importer:
                warnings.append(f"{context} contains an invalid workspace importer path")
                continue
            data = _workspace_manifest(root, importer)
            if data is None:
                warnings.append(
                    f"{context} could not read the package manifest for importer {importer}"
                )
            else:
                workspace_paths.add(importer)
            workspaces[importer] = _workspace(importer, section, source, data or {}, "importers")

    pinned_packages: dict[str, Package] = {}
    for lock_key, metadata in raw_packages.items():
        location = f"{section}:packages[{_evidence_key(lock_key)}]"
        package = (
            _lock_package(
                lock_key,
                metadata,
                section,
                source,
                root,
                workspace_paths,
                integrity_target,
                warnings,
            )
            if isinstance(metadata, dict)
            else None
        )
        if package is None:
            warnings.append(f"{READER_NAME} could not read package at {location}")
        else:
            pinned_packages[lock_key] = package

    nodes: dict[str, Package] = {}
    used: set[str] = set()
    for ref, metadata in snapshots.items():
        base = _snapshot_base(ref, pinned_packages)
        if base is None or not isinstance(metadata, dict):
            warnings.append(
                f"{context} could not match snapshot {_evidence_key(ref)} to a package record"
            )
            continue
        used.add(base)
        original = pinned_packages[base]
        snapshot_key = _evidence_key(ref)
        nodes[ref] = replace(
            original,
            metadata={
                **original.metadata,
                "lock_occurrence_id": f"{READER_NAME}:{section}:snapshots[{snapshot_key}]",
                "pnpm_snapshot_key": snapshot_key,
            },
        )
    for base, package in pinned_packages.items():
        if base not in used:
            nodes[base] = package
            warnings.append(f"{context} package {_evidence_key(base)} has no dependency snapshot")

    edges: list[DependencyEdge] = []
    direct: set[str] = set()
    for table, parents in (("importers", importers), ("snapshots", snapshots)):
        for key, record in parents.items():
            if not isinstance(record, dict):
                warnings.append(f"{context} {table}[{_evidence_key(key)}] is not a mapping")
                continue
            importer = table == "importers"
            parent = workspaces.get(key) if importer else nodes.get(key)
            if parent is None and (not importer or section != "bootstrap"):
                continue
            location = f"{section}:{table}[{_evidence_key(key)}]"
            for field, group in _DEPENDENCY_FIELDS:
                dependencies = _mapping(record, field, location, warnings)
                for alias, value in dependencies.items():
                    ref = _text(value.get("version") if isinstance(value, dict) else value)
                    target = (
                        _resolve_link(
                            ref, key if importer else ".", workspaces, section, source, root
                        )
                        if ref and ref.startswith("link:")
                        else _resolve_ref(alias, ref, nodes)
                    )
                    if target is None:
                        warnings.append(
                            f"{READER_NAME} unresolved dependency at {location}.{field}[{_evidence_key(alias)}]"
                        )
                        continue
                    child, child_location = target
                    if importer and child_location.startswith("snapshots["):
                        direct.add(child.metadata["lock_occurrence_id"])
                    edges.append(
                        DependencyEdge(
                            parent_key=parent.key if parent else None,
                            child_key=child.key,
                            parent_name=parent.name if parent else None,
                            parent_version=parent.version if parent else None,
                            child_name=child.name,
                            child_version=child.version,
                            dependency_kind="direct" if importer else "transitive",
                            groups=(group,) if group else (),
                            evidence=(
                                replace(
                                    source,
                                    detail=f"{location}.{field}[{_evidence_key(alias)}] -> {child_location}",
                                ),
                            ),
                        )
                    )

    packages = [
        replace(package, dependency_kind="direct")
        if package.metadata["lock_occurrence_id"] in direct
        else package
        for package in nodes.values()
    ]
    return [*packages, *workspaces.values()], edges


def _lock_package(
    lock_key: str,
    metadata: dict[str, Any],
    section: str,
    source: SourceEvidence,
    root: Path,
    workspace_paths: set[str],
    integrity_target: object,
    warnings: list[str],
) -> Package | None:
    name, separator, ref = (
        lock_key[1:].partition("@") if lock_key.startswith("@") else lock_key.partition("@")
    )
    if lock_key.startswith("@"):
        name = f"@{name}"
    if not separator or not ref or not _PACKAGE_NAME.fullmatch(name):
        return None

    safe_lock_key = _evidence_key(lock_key)
    location = f"{section}:packages[{safe_lock_key}]"
    evidence = replace(source, detail=location)
    resolution = _mapping(metadata, "resolution", location, warnings)
    tarball = _text(resolution.get("tarball"))
    integrity = _text(resolution.get("integrity"))
    version = _semver(ref)
    source_kind = "registry" if version is not None else "unknown"
    details: dict[str, Any] = {
        "pnpm_document": section,
        "pnpm_lock_key": safe_lock_key,
        "lock_occurrence_id": f"{READER_NAME}:{location}",
    }
    if "tarball" in resolution:
        details["pnpm_tarball_declared"] = True
    if set(resolution) - {"integrity", "tarball", "revision"}:
        details["pnpm_other_source_declared"] = True

    is_directory = resolution.get("type") == "directory"
    if is_directory or ref.startswith("file:"):
        details["local_workspace"] = True
        source_path = _text(resolution.get("directory")) or ref.removeprefix("file:")
        source_kind = (
            "workspace"
            if is_directory and _relative_path(".", source_path) in workspace_paths
            else "path"
        )
        details["source_path"] = _evidence_key(source_path)
        version = _semver(_text(metadata.get("version")))
    elif (
        resolution.get("type") == "git"
        or _text(resolution.get("repo"))
        or ref.lower().startswith(
            ("git+", "git://", "ssh:", "git@", "github:", "gitlab:", "bitbucket:")
        )
    ):
        source_kind = "git"
        details["source_url"] = _evidence_key(_text(resolution.get("repo")) or ref)
        commit = _text(resolution.get("commit"))
        if commit and re.fullmatch(r"[0-9A-Fa-f]{40}(?:[0-9A-Fa-f]{24})?", commit):
            details["vcs_ref"] = commit
        version = _semver(_text(metadata.get("version")))
    elif ref.lower().startswith(("https://", "http://")):
        source_kind = "url"
        tarball = tarball or ref
        details["source_url"] = _evidence_key(ref)
        details["has_hash"] = bool(integrity)
        version = _semver(_text(metadata.get("version")))

    details["source_kind"] = source_kind
    for key in ("os", "cpu", "libc"):
        values = metadata.get(key)
        if isinstance(values, list) and all(isinstance(value, str) for value in values):
            details[key] = values

    if is_directory:
        if tarball or integrity:
            warnings.append(
                f"{READER_NAME} unexpected archive evidence for directory at {location}"
            )
        artifact_url = None
    elif source_kind == "path":
        artifact_url = _local_archive(root, tarball or ref)
        if artifact_url is None:
            warnings.append(f"{READER_NAME} unsupported local archive location for {location}")
    else:
        artifact_url = _http_url(tarball)
        if tarball is not None and artifact_url is None:
            warnings.append(f"{READER_NAME} unsupported tarball location for {location}")
    registry = _registry_from_resolved(artifact_url) if source_kind == "registry" else None
    revision = resolution.get("revision", "0")
    if revision != "0" or integrity_target != "tgz":
        details["pnpm_integrity_target"] = (
            integrity_target if isinstance(integrity_target, str) else "unknown"
        )
        if revision != "0":
            details["pnpm_registry_revision"] = revision if isinstance(revision, str) else "unknown"
            warnings.append(f"{READER_NAME} cannot verify registry revision for {location}")
        artifact_url = None
    artifacts = (
        (
            Artifact(
                kind="npm-tarball",
                url=artifact_url,
                hash=integrity,
                source=registry,
                evidence=(evidence,),
            ),
        )
        if artifact_url or integrity
        else ()
    )
    return Package(
        name=name,
        version=version,
        ecosystem="npm",
        dependency_kind="transitive",
        source_registry=registry,
        artifacts=artifacts,
        evidence=(evidence,),
        metadata=details,
    )


def _snapshot_base(ref: str, packages: dict[str, Package]) -> str | None:
    candidate = ref
    while candidate not in packages:
        candidate, separator, _ = candidate.rpartition("(")
        if not separator:
            return None
    return candidate


def _workspace_manifest(root: Path, importer: str) -> dict[str, Any] | None:
    try:
        manifest = (root / importer / "package.json").resolve(strict=True)
        if manifest.is_relative_to(root) and manifest.is_file():
            raw = json.loads(manifest.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                return raw
    except (OSError, RuntimeError, UnicodeError, ValueError):
        pass
    return None


def _workspace(
    importer: str, section: str, source: SourceEvidence, data: dict[str, Any], table: str
) -> Package:
    location = f"{section}:{table}[{importer}]"
    evidence = replace(source, detail=location)
    name = _text(data.get("name"))
    return Package(
        name=name if name and _PACKAGE_NAME.fullmatch(name) else f"workspace:{importer}",
        version=_semver(_text(data.get("version"))),
        ecosystem="npm",
        dependency_kind="project",
        evidence=(evidence,),
        metadata={
            "pnpm_document": section,
            "pnpm_importer" if table == "importers" else "pnpm_link": importer,
            "lock_occurrence_id": f"{READER_NAME}:{location}",
            "local_workspace": True,
            "source_kind": "workspace",
        },
    )


def _resolve_ref(
    name: str,
    ref: str | None,
    nodes: dict[str, Package],
) -> tuple[Package, str] | None:
    if ref is None:
        return None
    key = ref.removeprefix("npm:")
    for candidate in (key, f"{name}@{key}"):
        if candidate in nodes:
            return nodes[candidate], f"snapshots[{_evidence_key(candidate)}]"
    return None


def _resolve_link(
    ref: str,
    directory: str,
    workspaces: dict[str, Package],
    section: str,
    source: SourceEvidence,
    root: Path,
) -> tuple[Package, str] | None:
    path = _relative_path(directory, ref.removeprefix("link:"))
    if path is None:
        return None
    if path not in workspaces:
        data = _workspace_manifest(root, path)
        if data is None:
            return None
        workspaces[path] = _workspace(path, section, source, data, "links")
    child = workspaces[path]
    table = "importers" if "pnpm_importer" in child.metadata else "links"
    return child, f"{table}[{path}]"


def _relative_path(directory: str, path: str) -> str | None:
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        return None
    normalized = posixpath.normpath(posixpath.join(directory, path))
    if normalized == ".." or normalized.startswith("../"):
        return None
    return normalized


def _http_url(value: str | None) -> str | None:
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme in {"http", "https"}
            and parsed.hostname
            and parsed.username is None
            and not parsed.query
            and not parsed.fragment
            and (parsed.port is None or parsed.port > 0)
        ):
            return value
    except ValueError:
        pass
    return None


def _local_archive(root: Path, value: str) -> str | None:
    """Resolve an archive URL without opening it or leaving the repository."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"", "file"} or parsed.netloc or parsed.query or parsed.fragment:
            return None
        path = Path(unquote(parsed.path))
        resolved = (root / path).resolve()
        if resolved.is_relative_to(root) and resolved.name.endswith((".tgz", ".tar.gz", ".tar")):
            return resolved.as_uri()
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _evidence_key(value: str) -> str:
    """Keep opaque reference IDs distinct without displaying URL credentials."""

    def redact(match: re.Match[str]) -> str:
        url = match.group()
        try:
            parsed = urlsplit(url)
            if parsed.username is None and not parsed.query:
                return url
        except ValueError:
            pass
        return f"<url:{hashlib.sha256(url.encode()).hexdigest()[:16]}>"

    return _URL_IN_REF.sub(redact, value)


def _mapping(obj: dict[str, Any], key: str, location: str, warnings: list[str]) -> dict[str, Any]:
    value = obj.get(key, {})
    if isinstance(value, dict):
        return value
    warnings.append(f"{location}.{key} is not a mapping")
    return {}


def _semver(value: str | None) -> str | None:
    try:
        return value if value is not None and npm_semver_key(value) is not None else None
    except ValueError:
        return None


def _text(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None
