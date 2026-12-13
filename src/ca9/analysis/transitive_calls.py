"""Demand-driven static call-graph stitching into installed Python dependencies.

Given a repository's direct calls into third-party wrappers (for example
``flask.send_from_directory``), this module inspects the installed package's
static ``.py`` source files on demand—never importing or executing them—to
determine whether a concrete call chain reaches a vulnerable transitive target
(for example ``werkzeug.security.safe_join``).
"""

from __future__ import annotations

import ast
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from ca9.analysis._import_bindings import ImportBindings
from ca9.analysis.api_usage import (
    _build_parent_map,
    _get_source_line,
    _LocalTypeBindings,
)
from ca9.analysis.ast_scanner import iter_runtime_python_files, read_python_source
from ca9.analysis.package_imports import locate_package
from ca9.models import ApiTarget, ApiUsageHit

_MAX_DEPTH = 4
_MAX_FILES_PARSED = 80
_STDLIB_NAMES = getattr(sys, "stdlib_module_names", frozenset())


@dataclass(frozen=True)
class _RepoExternalCall:
    file_path: str
    line: int
    col: int
    snippet: str | None
    fqname: str


@dataclass
class _ParsedModule:
    module: str
    is_package: bool
    tree: ast.Module
    reexports: dict[str, str]
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef]
    bindings: ImportBindings
    local_types: _LocalTypeBindings


def _resolve_relative_module(
    current_module: str, is_package: bool, level: int, mod: str | None
) -> str:
    if level == 0:
        return mod or ""
    package = current_module if is_package else current_module.rpartition(".")[0]
    parts = package.split(".") if package else []
    if level > 1:
        trim = level - 1
        parts = parts[:-trim] if trim <= len(parts) else []
    base = ".".join(parts)
    if mod:
        return f"{base}.{mod}" if base else mod
    return base


def _parse_module_info(module: str, path: Path) -> _ParsedModule | None:
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError, ValueError, RecursionError):
        return None

    is_package = path.name == "__init__.py"
    reexports: dict[str, str] = {}
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    methods: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}

    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            base = _resolve_relative_module(module, is_package, node.level, node.module)
            if not base:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                reexports[local] = f"{base}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                reexports[local] = alias.name if alias.asname else local
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods[(node.name, item.name)] = item

    parent_map = _build_parent_map(tree)
    bindings = ImportBindings(tree, parent_map)
    local_types = _LocalTypeBindings(tree, parent_map, bindings)
    return _ParsedModule(
        module=module,
        is_package=is_package,
        tree=tree,
        reexports=reexports,
        functions=functions,
        methods=methods,
        bindings=bindings,
        local_types=local_types,
    )


def _resolve_call_in_module(
    call: ast.Call,
    mod: _ParsedModule,
    enclosing_class: str | None = None,
) -> str | None:
    base = call.func
    attrs: list[str] = []
    while isinstance(base, ast.Attribute):
        attrs.append(base.attr)
        base = base.value

    if not isinstance(base, ast.Name):
        return None

    if enclosing_class and attrs and base.id in ("self", "cls"):
        return ".".join((mod.module, enclosing_class, *reversed(attrs)))

    # First check explicit relative/absolute reexports or module-level imports
    if base.id in mod.reexports:
        return ".".join((mod.reexports[base.id], *reversed(attrs)))

    binding = mod.bindings.resolve(base)
    if binding is not None:
        return ".".join((binding.qualified, *reversed(attrs)))

    if attrs:
        inferred = mod.local_types.resolve(base)
        if inferred is not None:
            return ".".join((inferred, *reversed(attrs)))

    # Local function or class call inside the same module
    if not attrs and base.id in mod.functions:
        return f"{mod.module}.{base.id}"

    return None


@dataclass
class _DependencyCallTracer:
    search_path: list[str]
    max_depth: int = _MAX_DEPTH
    max_files: int = _MAX_FILES_PARSED
    _pkg_roots: dict[str, Path | None] = field(default_factory=dict)
    _modules: dict[str, _ParsedModule | None] = field(default_factory=dict)
    _files_parsed: int = 0

    def _pkg_root(self, top_pkg: str) -> Path | None:
        if top_pkg not in self._pkg_roots:
            if top_pkg in _STDLIB_NAMES:
                self._pkg_roots[top_pkg] = None
            else:
                self._pkg_roots[top_pkg] = locate_package(top_pkg, self.search_path)
        return self._pkg_roots[top_pkg]

    def _module_file(self, module_name: str) -> Path | None:
        parts = module_name.split(".")
        root = self._pkg_root(parts[0])
        if root is None:
            return None
        if len(parts) == 1:
            return root / "__init__.py" if root.is_dir() else root
        if not root.is_dir():
            return None
        base = root.joinpath(*parts[1:])
        if (base / "__init__.py").is_file():
            return base / "__init__.py"
        py_file = base.with_name(parts[-1] + ".py")
        if py_file.is_file():
            return py_file
        return None

    def _load_module(self, module_name: str) -> _ParsedModule | None:
        if module_name in self._modules:
            return self._modules[module_name]
        if self._files_parsed >= self.max_files:
            return None
        path = self._module_file(module_name)
        if path is None:
            self._modules[module_name] = None
            return None
        self._files_parsed += 1
        parsed = _parse_module_info(module_name, path)
        self._modules[module_name] = parsed
        return parsed

    def _split_symbol(self, fqname: str) -> tuple[_ParsedModule, tuple[str, ...]] | None:
        parts = fqname.split(".")
        for i in range(len(parts) - 1, 0, -1):
            mod_name = ".".join(parts[:i])
            mod = self._load_module(mod_name)
            if mod is not None:
                return mod, tuple(parts[i:])
        return None

    def trace_to_targets(
        self,
        start_fqname: str,
        targets_by_name: dict[str, ApiTarget],
    ) -> tuple[ApiTarget, tuple[str, ...]] | None:
        """Bounded demand-driven BFS from ``start_fqname`` to any target in ``targets_by_name``."""
        queue: deque[tuple[str, tuple[str, ...], int]] = deque([(start_fqname, (start_fqname,), 0)])
        visited: set[str] = {start_fqname}

        while queue:
            current, chain, depth = queue.popleft()
            if depth >= self.max_depth:
                continue

            located = self._split_symbol(current)
            if located is None:
                continue
            mod, remainder = located
            if not remainder:
                continue

            # Follow symbol re-export chains (e.g. flask.send_from_directory -> flask.helpers.send_from_directory)
            head = remainder[0]
            if (
                head in mod.reexports
                and head not in mod.functions
                and not any(cls == head for cls, _ in mod.methods)
            ):
                reexported = mod.reexports[head]
                if len(remainder) > 1:
                    reexported = ".".join((reexported, *remainder[1:]))
                if reexported in targets_by_name:
                    return targets_by_name[reexported], (*chain, reexported)
                if reexported not in visited:
                    visited.add(reexported)
                    queue.append((reexported, (*chain, reexported), depth))
                continue

            func_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None
            enclosing_class: str | None = None
            if len(remainder) == 1:
                func_node = mod.functions.get(remainder[0])
            elif len(remainder) == 2:
                enclosing_class = remainder[0]
                func_node = mod.methods.get((remainder[0], remainder[1]))

            if func_node is None:
                continue

            for sub in ast.walk(func_node):
                if not isinstance(sub, ast.Call):
                    continue
                callee = _resolve_call_in_module(sub, mod, enclosing_class=enclosing_class)
                if not callee:
                    continue
                if callee in targets_by_name:
                    return targets_by_name[callee], (*chain, callee)
                if callee not in visited and depth + 1 < self.max_depth:
                    visited.add(callee)
                    queue.append((callee, (*chain, callee), depth + 1))

        return None


def _collect_repo_external_calls(repo_root: Path) -> list[_RepoExternalCall]:
    calls: list[_RepoExternalCall] = []
    for py_file in iter_runtime_python_files(repo_root):
        try:
            source = read_python_source(py_file)
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, SyntaxError, UnicodeError, ValueError, RecursionError):
            continue

        parent_map = _build_parent_map(tree)
        bindings = ImportBindings(tree, parent_map)
        local_types = _LocalTypeBindings(tree, parent_map, bindings)
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            base = node.func
            attrs: list[str] = []
            while isinstance(base, ast.Attribute):
                attrs.append(base.attr)
                base = base.value
            if not isinstance(base, ast.Name):
                continue

            binding = bindings.resolve(base)
            if binding is not None:
                fqname = ".".join((binding.qualified, *reversed(attrs)))
            elif attrs:
                inferred = local_types.resolve(base)
                if inferred is None:
                    continue
                fqname = ".".join((inferred, *reversed(attrs)))
            else:
                continue

            top = fqname.split(".", 1)[0]
            if top in _STDLIB_NAMES:
                continue

            calls.append(
                _RepoExternalCall(
                    file_path=str(py_file),
                    line=node.lineno,
                    col=node.col_offset,
                    snippet=_get_source_line(source_lines, node.lineno),
                    fqname=fqname,
                )
            )
    return calls


def find_transitive_api_usage(
    repo_root: Path,
    targets: list[ApiTarget],
    *,
    search_path: list[str] | None = None,
    max_depth: int = _MAX_DEPTH,
) -> list[ApiUsageHit]:
    """Find repo call sites that statically reach ``targets`` through installed dependency code."""
    if not targets:
        return []

    targets_by_name = {alias: target for target in targets for alias in target.aliases}
    targets_by_name.update((target.fqname, target) for target in targets)

    external_calls = _collect_repo_external_calls(repo_root)
    if not external_calls:
        return []

    effective_path = list(search_path) if search_path is not None else list(sys.path)
    tracer = _DependencyCallTracer(search_path=effective_path, max_depth=max_depth)

    # Memoize per unique external fqname so repeated calls in the repo trace once.
    trace_cache: dict[str, tuple[ApiTarget, tuple[str, ...]] | None] = {}
    hits: list[ApiUsageHit] = []
    seen_locations: set[tuple[str, int, str]] = set()

    for call in external_calls:
        if call.fqname in targets_by_name:
            continue
        call_top = call.fqname.split(".", 1)[0]
        # Only stitch cross-package wrappers (e.g. flask.send_from_directory -> werkzeug.security.safe_join).
        # Same-package safe wrappers (like yaml.safe_load -> yaml.load(..., SafeLoader)) often pass
        # hardened arguments internally and must not be treated as unsafe calls to the lower-level API.
        cross_pkg_targets = {
            k: v for k, v in targets_by_name.items() if k.split(".", 1)[0] != call_top
        }
        if not cross_pkg_targets:
            continue
        if call.fqname not in trace_cache:
            trace_cache[call.fqname] = tracer.trace_to_targets(call.fqname, cross_pkg_targets)
        matched = trace_cache[call.fqname]
        if matched is None:
            continue
        target, chain = matched
        key = (call.file_path, call.line, target.fqname)
        if key in seen_locations:
            continue
        seen_locations.add(key)
        hits.append(
            ApiUsageHit(
                file_path=call.file_path,
                line=call.line,
                col=call.col,
                match_type="transitive_call",
                matched_target=target.fqname,
                code_snippet=call.snippet,
                confidence=75,
                notes=(f"transitive call chain: {' -> '.join(chain)}",),
            )
        )

    return hits
