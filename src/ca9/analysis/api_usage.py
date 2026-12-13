from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from ca9.analysis._import_bindings import ImportBindings
from ca9.analysis.ast_scanner import iter_runtime_python_files, read_python_source
from ca9.models import ApiTarget, ApiUsageHit


@dataclass
class FileSymbolIndex:
    file_path: str
    module_aliases: dict[str, str] = field(default_factory=dict)
    symbol_aliases: dict[str, str] = field(default_factory=dict)
    parse_error: str | None = None


def build_file_index(file_path: str, source: str) -> FileSymbolIndex:
    index = FileSymbolIndex(file_path=file_path)

    try:
        tree = ast.parse(source, filename=file_path)
    except (SyntaxError, ValueError, RecursionError) as e:
        index.parse_error = str(e)
        return index

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    name = alias.asname
                else:
                    name = alias.name
                index.module_aliases[name] = alias.name

        elif isinstance(node, ast.ImportFrom):
            if node.module is None:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                if alias.asname:
                    local_name = alias.asname
                else:
                    local_name = alias.name
                fqname = f"{node.module}.{alias.name}"
                index.symbol_aliases[local_name] = fqname

    return index


def _resolve_call_fqname(
    node: ast.expr,
    index: FileSymbolIndex,
) -> str | None:
    if isinstance(node, ast.Name):
        name = node.id
        if name in index.symbol_aliases:
            return index.symbol_aliases[name]
        if name in index.module_aliases:
            return index.module_aliases[name]
        return None

    if isinstance(node, ast.Attribute):
        base = _resolve_attr_chain(node.value, index)
        if base is not None:
            return f"{base}.{node.attr}"
        return None

    return None


def _resolve_attr_chain(
    node: ast.expr,
    index: FileSymbolIndex,
) -> str | None:
    if isinstance(node, ast.Name):
        name = node.id
        if name in index.module_aliases:
            return index.module_aliases[name]
        if name in index.symbol_aliases:
            return index.symbol_aliases[name]
        return None

    if isinstance(node, ast.Attribute):
        base = _resolve_attr_chain(node.value, index)
        if base is not None:
            return f"{base}.{node.attr}"
        return None

    return None


def _classify_match(fqname: str, target: ApiTarget) -> str:
    if target.kind == "class":
        return "class_instantiation"
    if "." in fqname:
        parts = fqname.rsplit(".", 1)
        if parts[0] in ("", None):
            return "direct_call"
        return "attribute_call"
    return "imported_symbol_call"


def _get_source_line(source_lines: list[str], lineno: int) -> str | None:
    if 0 < lineno <= len(source_lines):
        return source_lines[lineno - 1].strip()[:120]
    return None


_MATCH_TYPE_CONFIDENCE: dict[str, int] = {
    "direct_call": 90,
    "class_instantiation": 85,
    "attribute_call": 80,
    "method_call": 80,
    "imported_symbol_call": 75,
    "symbol_reference": 50,
}


def _resolve_imported_expr(node: ast.expr, bindings: ImportBindings) -> str | None:
    """Resolve an imported name or attribute chain (e.g. ``requests.Session``)."""
    base = node
    attrs: list[str] = []
    while isinstance(base, ast.Attribute):
        attrs.append(base.attr)
        base = base.value
    if not isinstance(base, ast.Name):
        return None
    binding = bindings.resolve(base)
    if binding is None:
        return None
    return ".".join((binding.qualified, *reversed(attrs)))


def _resolve_type_annotation(ann: ast.expr | None, bindings: ImportBindings) -> str | None:
    """Resolve a simple or Optional/Union PEP 484 type annotation to an imported fqname."""
    if ann is None:
        return None
    direct = _resolve_imported_expr(ann, bindings)
    if direct is not None:
        return direct
    # Optional[T]
    if isinstance(ann, ast.Subscript):
        outer = _resolve_imported_expr(ann.value, bindings)
        outer_name = ann.value.id if isinstance(ann.value, ast.Name) else ""
        if outer in ("typing.Optional", "Optional") or outer_name == "Optional":
            return _resolve_type_annotation(ann.slice, bindings)
    # T | None or None | T
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        left_none = isinstance(ann.left, ast.Constant) and ann.left.value is None
        right_none = isinstance(ann.right, ast.Constant) and ann.right.value is None
        if right_none:
            return _resolve_type_annotation(ann.left, bindings)
        if left_none:
            return _resolve_type_annotation(ann.right, bindings)
    return None


class _LocalTypeBindings:
    """Jarvis-style flow-sensitive, function-scoped type tracker for imported classes."""

    def __init__(
        self,
        tree: ast.Module,
        parents: dict[int, ast.AST],
        bindings: ImportBindings,
    ) -> None:
        self._bindings = bindings
        self._parents = parents
        # scope -> var_name -> list[(pos | None, qualified_type | None)]
        self._types: dict[ast.AST, dict[str, list[tuple[tuple[int, int] | None, str | None]]]] = {}
        # with-statement body scope: with_node -> var_name -> qualified_type
        self._with_types: dict[int, dict[str, str]] = {}
        self._collect_scope(tree, tree.body)

    def _record(
        self,
        scope: ast.AST,
        name: str,
        pos: tuple[int, int] | None,
        qtype: str | None,
    ) -> None:
        self._types.setdefault(scope, {}).setdefault(name, []).append((pos, qtype))

    def _infer_value_type(
        self, value: ast.expr | None, scope: ast.AST, pos: tuple[int, int]
    ) -> str | None:
        if value is None:
            return None
        if isinstance(value, ast.Call):
            return _resolve_imported_expr(value.func, self._bindings)
        if isinstance(value, ast.Name):
            return self._lookup_in_scope(scope, value.id, pos)
        return None

    def _collect_scope(self, scope: ast.AST, body: list[ast.stmt]) -> None:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in (
                *scope.args.posonlyargs,
                *scope.args.args,
                *scope.args.kwonlyargs,
            ):
                ann_type = _resolve_type_annotation(arg.annotation, self._bindings)
                if ann_type is not None:
                    self._record(scope, arg.arg, (0, 0), ann_type)

        for stmt in body:
            self._collect_stmt(scope, stmt, direct=True)

    def _collect_stmt(self, scope: ast.AST, stmt: ast.stmt, *, direct: bool) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._collect_scope(stmt, stmt.body)
            return
        if isinstance(stmt, ast.ClassDef):
            for child in stmt.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._collect_scope(child, child.body)
            return

        pos = (stmt.end_lineno or stmt.lineno, stmt.end_col_offset or 0) if direct else None
        read_pos = (stmt.lineno, stmt.col_offset)

        if isinstance(stmt, ast.Assign):
            inferred = self._infer_value_type(stmt.value, scope, read_pos) if direct else None
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    self._record(scope, target.id, pos, inferred)
                else:
                    for sub in ast.walk(target):
                        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                            self._record(scope, sub.id, pos, None)
            return

        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            inferred = None
            if direct:
                inferred = self._infer_value_type(stmt.value, scope, read_pos)
                if inferred is None:
                    inferred = _resolve_type_annotation(stmt.annotation, self._bindings)
            self._record(scope, stmt.target.id, pos, inferred)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            with_map: dict[str, str] = {}
            for item in stmt.items:
                if isinstance(item.optional_vars, ast.Name):
                    inferred = self._infer_value_type(item.context_expr, scope, read_pos)
                    if inferred is not None:
                        with_map[item.optional_vars.id] = inferred
                    # Outside direct flow, treat as unbound after with block
                    self._record(scope, item.optional_vars.id, None, None)
            if with_map:
                self._with_types[id(stmt)] = with_map
            for child in stmt.body:
                self._collect_stmt(scope, child, direct=False)
            return

        # Recurse into compound statements (if/for/while/try/match) marking writes as non-direct
        # so conditional rebindings conservatively clear certainty (zero FP).
        for field_name in ("body", "orelse", "finalbody"):
            sub_stmts = getattr(stmt, field_name, None)
            if isinstance(sub_stmts, list):
                for child in sub_stmts:
                    if isinstance(child, ast.stmt):
                        self._collect_stmt(scope, child, direct=False)
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                for child in handler.body:
                    self._collect_stmt(scope, child, direct=False)

    def _lookup_in_scope(
        self,
        scope: ast.AST,
        name: str,
        position: tuple[int, int],
    ) -> str | None:
        entries = self._types.get(scope, {}).get(name)
        if not entries:
            return None
        ordered = [(pos, qtype) for pos, qtype in entries if pos is not None and pos <= position]
        last = max(ordered, key=lambda item: item[0])[1] if ordered else None
        values = {qtype for pos, qtype in entries if pos is None}
        if last is not None or ordered:
            values.add(last)
        if len(values) == 1:
            return values.pop()
        return None

    def resolve(self, node: ast.Name) -> str | None:
        # Check enclosing ``with C() as x:`` blocks first
        cur: ast.AST | None = node
        while cur is not None:
            with_map = self._with_types.get(id(cur))
            if with_map and node.id in with_map:
                return with_map[node.id]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                break
            cur = self._parents.get(id(cur))

        scope = self._bindings._scope(node)
        return self._lookup_in_scope(scope, node.id, (node.lineno, node.col_offset))


def _build_parent_map(tree: ast.Module) -> dict[int, ast.AST]:
    parent_map: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent_map[id(child)] = node
    return parent_map


def scan_file_for_api_usage(
    file_path: str,
    source: str,
    targets: list[ApiTarget],
) -> list[ApiUsageHit]:
    # Match exact owners or a re-export explicitly named by the rule.
    # Different classes in a package can implement unrelated methods of the same name.
    targets_by_name = {alias: target for target in targets for alias in target.aliases}
    targets_by_name.update((target.fqname, target) for target in targets)

    try:
        tree = ast.parse(source, filename=file_path)
    except (SyntaxError, ValueError, RecursionError):
        return []

    parent_map = _build_parent_map(tree)
    bindings = ImportBindings(tree, parent_map)
    local_types = _LocalTypeBindings(tree, parent_map, bindings)
    source_lines = source.splitlines()
    hits: list[ApiUsageHit] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            base = node.func
            attributes: list[str] = []
            while isinstance(base, ast.Attribute):
                attributes.append(base.attr)
                base = base.value
            binding = bindings.resolve(base) if isinstance(base, ast.Name) else None
            resolved_via_type = False
            if binding is not None:
                resolved = ".".join((binding.qualified, *reversed(attributes)))
            elif attributes and isinstance(base, ast.Name):
                inferred_type = local_types.resolve(base)
                if inferred_type is not None:
                    resolved = ".".join((inferred_type, *reversed(attributes)))
                    resolved_via_type = True
                else:
                    resolved = None
            else:
                resolved = None
            if resolved is None:
                continue

            target = targets_by_name.get(resolved)
            if target is None:
                continue

            match_type = "method_call" if resolved_via_type else _classify_match(resolved, target)
            hits.append(
                ApiUsageHit(
                    file_path=file_path,
                    line=node.lineno,
                    col=node.col_offset,
                    match_type=match_type,
                    matched_target=target.fqname,
                    code_snippet=_get_source_line(source_lines, node.lineno),
                    confidence=_MATCH_TYPE_CONFIDENCE.get(match_type, 80),
                )
            )

        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if _is_call_func(node, parent_map):
                continue
            binding = bindings.resolve(node)
            if binding and binding.from_import:
                target = targets_by_name.get(binding.qualified)
                if target:
                    hits.append(
                        ApiUsageHit(
                            file_path=file_path,
                            line=node.lineno,
                            col=node.col_offset,
                            match_type="symbol_reference",
                            matched_target=target.fqname,
                            code_snippet=_get_source_line(source_lines, node.lineno),
                            confidence=_MATCH_TYPE_CONFIDENCE["symbol_reference"],
                        )
                    )

    by_location: dict[tuple[int, str], ApiUsageHit] = {}
    for hit in hits:
        key = (hit.line, hit.matched_target)
        previous = by_location.get(key)
        if previous is None or previous.match_type == "symbol_reference":
            by_location[key] = hit

    return list(by_location.values())


def _is_call_func(node: ast.Name, parent_map: dict[int, ast.AST]) -> bool:
    parent = parent_map.get(id(node))
    return isinstance(parent, ast.Call) and parent.func is node


def find_api_usage(
    repo_root: Path,
    targets: list[ApiTarget],
) -> list[ApiUsageHit]:
    if not targets:
        return []

    all_hits: list[ApiUsageHit] = []

    for py_file in iter_runtime_python_files(repo_root):
        try:
            source = read_python_source(py_file)
        except (OSError, SyntaxError, UnicodeError):
            continue

        hits = scan_file_for_api_usage(str(py_file), source, targets)
        all_hits.extend(hits)

    return all_hits
