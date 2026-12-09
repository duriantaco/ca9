"""Select TypeScript sources explicitly reached from npm runtime entry points."""

from __future__ import annotations

import json
import posixpath
import re
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath
from typing import Any

from ca9.analyzers.js_flow import mask_javascript

_JS_SUFFIXES = (".js", ".cjs", ".mjs")
TYPESCRIPT_SUFFIXES = (".ts", ".cts", ".mts")
_DECLARATION_SUFFIXES = (".d.ts", ".d.cts", ".d.mts")
_MAX_GRAPH_TEXT = 16 * 1024 * 1024
_MODULE_REFERENCE = re.compile(
    r"(?<![\w$.])(?:"
    r"(?P<call>require|import)\s*\(\s*|"
    r"(?P<declaration>import|export)\s+(?:(?P<clause>[\w$*{},\s]{1,256}?)\s+from\s+)?"
    r")(?P<quote>['\"`])(?P<specifier>\.{1,2}/[^'\"`\\\r\n?#$]{1,300})(?P=quote)"
)
_LOCAL_CALL_END = re.compile(r"\s*[,)]")
_TYPE_PREFIX = re.compile(r"^type\s+(?!as\b)")
_TYPE_REQUIRE_PREFIX = re.compile(r"\bimport\s+type\s+[\w$]+\s*=\s*$")
_TYPE_IMPORT_QUERY_PREFIX = re.compile(
    r"(?:\btype\s+[\w$]+(?:\s*<[^{};<>]{1,100}>)?\s*=|"
    r"\bdeclare\s+(?:const|let|var)\s+[\w$]+\s*:)\s*(?:typeof\s+)?$"
)
_LITERAL_PACK_PATH = re.compile(r"[A-Za-z0-9_@./-]+")
_PACKED_DOCUMENT = re.compile(r"(?i)(?:readme|licen[cs]e|copying)(?:\..*)?")


def omitted_from_declared_files(manifest: dict[str, Any], paths: tuple[str, ...]) -> bool:
    """Check omissions in an unambiguous, literal npm packing list."""
    files = manifest.get("files")
    if not isinstance(files, list):
        return False
    directories = manifest.get("directories")
    if directories and (not isinstance(directories, dict) or directories.get("bin")):
        return False
    bins = manifest.get("bin")
    if bins is None:
        bins = []
    elif isinstance(bins, str):
        bins = [bins]
    elif isinstance(bins, dict):
        bins = list(bins.values())
    else:
        return False
    main = manifest.get("main") or "index.js"
    browser = manifest.get("browser")
    entry_points = [main, *bins]
    if browser is not None:
        entry_points.append(browser)
    declared = []
    for value in (*files, *entry_points):
        if not isinstance(value, str) or not _LITERAL_PACK_PATH.fullmatch(value):
            return False
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts:
            return False
        declared.append(path)
    # Allow for extension and directory fallback on the main entry point.
    declared.append(PurePosixPath(f"{main}.js"))
    for value in paths:
        path = PurePosixPath(value)
        if "node_modules" in path.parts or path.is_absolute() or ".." in path.parts:
            return False
        if len(path.parts) == 1 and _PACKED_DOCUMENT.fullmatch(path.name):
            return False
        if any(path.is_relative_to(entry) for entry in declared):
            return False
    return bool(paths)


def is_typescript_source(path: str) -> bool:
    return path.endswith(TYPESCRIPT_SUFFIXES) and not path.endswith(_DECLARATION_SUFFIXES)


def local_runtime_module_paths(text: str, path: str, available_paths: set[str]) -> Iterator[str]:
    """Yield archive paths referenced by literal local module loads in this file."""
    for specifier in _local_module_references(text, path.endswith(TYPESCRIPT_SUFFIXES + (".tsx",))):
        target = _resolve_local(path, specifier, available_paths)
        if target is not None:
            yield target


def manifest_typescript_paths(
    files: set[str],
    read_text: Callable[[str], str | None],
    *,
    additional_roots: set[str] | None = None,
) -> tuple[set[str], bool]:
    """Use the archive's root manifest to identify potential runtime TypeScript."""
    from ca9.review.npm_entrypoints import resolve_manifest_entrypoints

    manifests = files & {"package.json", "package/package.json"}
    if len(manifests) != 1:
        return set(), False
    manifest_path = next(iter(manifests))
    text = read_text(manifest_path)
    if text is None:
        return set(), False
    try:
        manifest = json.loads(text)
    except (ValueError, RecursionError):
        return set(), False
    if not isinstance(manifest, dict):
        return set(), False
    directory = posixpath.dirname(manifest_path)
    if directory:
        files = {path for path in files if path.startswith(directory + "/")}
    try:
        entries = resolve_manifest_entrypoints(
            manifest, directory, files, {manifest_path: manifest}
        )
    except RecursionError:
        return set(), False
    return reachable_typescript(files, entries.paths | (additional_roots or set()), read_text)


def reachable_typescript(
    files: set[str],
    roots: set[str],
    read_text: Callable[[str], str | None],
    *,
    max_files: int = 3000,
) -> tuple[set[str], bool]:
    """Return runtime-referenced TypeScript paths and whether the walk reached its cap."""
    remaining = {path for path in files if is_typescript_source(path)}
    if not remaining:
        return set(), False
    candidates = {path for path in files if _is_runtime_source(path)}
    queued = candidates & roots
    pending = deque(sorted(queued))
    reached = set()
    examined = 0
    text_left = _MAX_GRAPH_TEXT
    while remaining and pending and examined < max_files and text_left > 0:
        path = pending.popleft()
        examined += 1
        if path in remaining:
            remaining.remove(path)
            reached.add(path)
            if not remaining:
                break
        text = read_text(path)
        if not text:
            continue
        text_left -= len(text)
        if text_left < 0:
            return reached, True
        for target in local_runtime_module_paths(text, path, files):
            if target in candidates and target not in queued:
                queued.add(target)
                pending.append(target)
    return reached, bool(remaining and pending)


def _is_runtime_source(path: str) -> bool:
    return (
        is_typescript_source(path)
        or path.endswith(_JS_SUFFIXES)
        or "." not in posixpath.basename(path)
    )


def _local_module_references(text: str, typescript: bool) -> Iterator[str]:
    if "./" not in text or not any(keyword in text for keyword in ("import", "export", "require")):
        return
    masked = mask_javascript(text)
    for match in _MODULE_REFERENCE.finditer(text):
        start, end = match.span()
        quote = match.start("quote")
        if masked[start : quote + 1] != text[start : quote + 1]:
            continue
        call = match.group("call")
        if call:
            if not _LOCAL_CALL_END.match(masked, end):
                continue
            if typescript:
                prefix = masked[max(0, start - 256) : start]
                # TypeScript uses import() in both expressions and erased types.
                if call == "import" and _TYPE_IMPORT_QUERY_PREFIX.search(prefix):
                    continue
                if call == "require" and _TYPE_REQUIRE_PREFIX.search(prefix):
                    continue
        else:
            clause = (match.group("clause") or "").strip()
            if (
                match.group("quote") == "`"
                or (match.group("declaration") == "export" and not clause)
                or _type_only_clause(clause)
            ):
                continue
        yield match.group("specifier")


def _type_only_clause(clause: str) -> bool:
    if _TYPE_PREFIX.match(clause):
        return True
    if clause.startswith("{") and clause.endswith("}"):
        names = [name.strip() for name in clause[1:-1].split(",") if name.strip()]
        return bool(names) and all(_TYPE_PREFIX.match(name) for name in names)
    return False


def _resolve_local(path: str, specifier: str, files: set[str]) -> str | None:
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), specifier))
    if target == ".." or target.startswith("../"):
        return None
    return next(
        (
            candidate
            for candidate in (
                target,
                *(target + suffix for suffix in _JS_SUFFIXES),
                *(posixpath.join(target, "index" + suffix) for suffix in _JS_SUFFIXES),
            )
            if candidate in files
        ),
        None,
    )
