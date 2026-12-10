"""Identify package scripts passed to a JavaScript runtime by lifecycle code."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterator
from functools import cached_property

from ca9.analyzers.js_flow import _block_end, _expression_end, _matching_close, mask_javascript

_MAX_SOURCE = 128 * 1024
_MAX_CALL = 4096
_IDENT = r"[A-Za-z_$][\w$]*"
_CALLEE = rf"{_IDENT}(?:\s*\.\s*{_IDENT})?"
_CALL = re.compile(rf"(?<![\w$.])(?P<callee>{_CALLEE})\s*\(")
_IMPORT = re.compile(
    rf"\bimport\s+(?P<clause>\{{[^}}]{{1,240}}\}}|\*\s+as\s+{_IDENT}|{_IDENT})"
    r"""\s+from\s+(['"])(?:node:)?(?P<module>child_process|path|url)\2""",
)
_DECLARATION = re.compile(
    rf"(?<![\w$.])(?P<kind>const|let|var|function|class)\s+(?P<name>{_IDENT})"
    r"(?:[ \t]*(?P<assignment>=(?!=|>))[ \t]*)?"
)
_PARAMETERS = re.compile(rf"\(([^();]{{0,240}})\)\s*(?:=>|\{{)|\b({_IDENT})\s*=>")
_MUTATED_MEMBER = re.compile(rf"(?<![\w$.])({_IDENT})\s*\.\s*({_IDENT})\s*=(?!=|>)")
_DESTRUCTURING = re.compile(r"(?<![\w$.])(?:const|let|var)\s*([\[{])")
_FUNCTION_HEADER = re.compile(rf"\b(?:async\s+)?function\s+({_IDENT})\s*$")
_CONDITIONAL_HEADER = re.compile(r"\b(?:if|catch|for|while|switch)\s*$")
_BLOCK_HEADER = re.compile(r"\b(?:try|else|finally|catch)\s*$")
_DEFERRED_EXPRESSION = re.compile(r"=>\s*$")
_LITERAL = re.compile(r"""(['"])([^'"\\\r\n]+)\1""")
_SCRIPT_FILENAME = re.compile(r"(?:\./)?[A-Za-z0-9_@./+-]+\.(?:js|cjs|mjs)")
_RUNNERS = frozenset({"node", "node.exe", "bun", "bun.exe"})
_PROCESS_APIS = frozenset({"execFile", "execFileSync", "spawn", "spawnSync"})


def local_process_script_paths(text: str, path: str, available_paths: set[str]) -> Iterator[str]:
    """Yield shipped scripts passed to a statically identified Node or Bun launcher."""
    if len(text) > _MAX_SOURCE or "child_process" not in text or "[" not in text:
        return
    source = _Source(text)
    launches = 0
    for call in _CALL.finditer(source.masked):
        api = source.builtin(call["callee"])
        if api is None or api[0] != "child_process" or api[1] not in _PROCESS_APIS:
            continue
        launches += 1
        if launches > 32:
            break
        closing = _matching_close(source.masked, call.end() - 1, _MAX_CALL)
        if closing is None:
            continue
        arguments = _parts(text[call.end() : closing], source.masked[call.end() : closing])
        if len(arguments) < 2 or not arguments[1].startswith("[") or not arguments[1].endswith("]"):
            continue
        if not source.is_runner(arguments[0], call.start()):
            continue
        first = _parts(arguments[1][1:-1], mask_javascript(arguments[1][1:-1]))[0]
        filename = source.module_script_filename(first, call.start())
        if filename is not None:
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), filename))
            if target in available_paths and source.active_call(call.start()):
                yield target


class _Source:
    def __init__(self, text: str) -> None:
        self.text = text
        self.masked = mask_javascript(text)
        self.imports = {}
        for match in _IMPORT.finditer(text):
            if not self.masked.startswith("import", match.start()):
                continue
            clause = match["clause"].strip()
            if clause.startswith("{"):
                for name in clause[1:-1].strip().split(","):
                    pair = re.split(r"\s+as\s+", name.strip())
                    if 1 <= len(pair) <= 2 and all(re.fullmatch(_IDENT, item) for item in pair):
                        self.imports[pair[-1]] = (match["module"], pair[0])
            else:
                self.imports[clause.split()[-1]] = (match["module"], None)
        self.declarations: dict[str, list[re.Match[str]]] = defaultdict(list)
        for match in _DECLARATION.finditer(self.masked):
            self.declarations[match["name"]].append(match)
        self.destructured = set()
        for match in _DESTRUCTURING.finditer(self.masked):
            closing = _matching_close(self.masked, match.end() - 1, 256)
            if closing is not None:
                self.destructured.update(re.findall(_IDENT, self.masked[match.end() : closing]))
        self.mutated_members = set(_MUTATED_MEMBER.findall(self.masked))
        self.binding_cache: dict[int, tuple[str, int]] = {}
        self.invoked_helpers: dict[str, bool] = {}

    @cached_property
    def parameters(self) -> set[str]:
        return {
            name
            for match in _PARAMETERS.finditer(self.masked)
            for name in re.findall(_IDENT, match.group(1) or match.group(2) or "")
        }

    def builtin(self, callee: str) -> tuple[str, str] | None:
        parts = re.split(r"\s*\.\s*", callee)
        bound = self.imports.get(parts[0])
        if bound is None or parts[0] in self.declarations or self._shadowed(parts[0]):
            return None
        module, member = bound
        if member is not None and len(parts) == 1:
            return module, member
        if member is None and len(parts) == 2 and (parts[0], parts[1]) not in self.mutated_members:
            return module, parts[1]
        return None

    def expression(self, expression: str, before: int) -> tuple[str, int]:
        """Resolve preceding immutable bindings in the scopes enclosing a use."""
        for _ in range(4):
            matches = self.declarations.get(expression)
            if not matches or len(matches) != 1 or self._shadowed(expression):
                break
            (match,) = matches
            if match["kind"] != "const" or match["assignment"] is None or match.end() >= before:
                break
            if match.start() not in self.binding_cache:
                end = _expression_end(self.masked, match.end())
                scope_end = _block_end(self.masked, end, len(self.masked))
                value = self.text[match.end() : end].strip()
                self.binding_cache[match.start()] = (value, scope_end)
            value, scope_end = self.binding_cache[match.start()]
            if before >= scope_end:
                break
            expression, before = value, match.start()
        return expression, before

    def call(self, expression: str, module: str, members: set[str]) -> list[str] | None:
        masked = mask_javascript(expression)
        call = _CALL.match(masked)
        if call is None or not expression.endswith(")"):
            return None
        api = self.builtin(call["callee"])
        if api is None or api[0] != module or api[1] not in members:
            return None
        if _matching_close(masked, call.end() - 1, _MAX_CALL) != len(expression) - 1:
            return None
        return _parts(expression[call.end() : -1], masked[call.end() : -1])

    def is_runner(self, expression: str, before: int) -> bool:
        expression, before = self.expression(expression, before)
        if re.fullmatch(r"process\s*\.\s*execPath", expression):
            return "process" not in self.declarations and not self._shadowed("process")
        arguments = self.call(expression, "path", {"join", "resolve"})
        if arguments:
            expression, _ = self.expression(arguments[-1], before)
        literal = _literal(expression)
        if literal in _RUNNERS:
            return True
        branches = re.fullmatch(r"[^?:]{1,120}\?\s*([^?:]+?)\s*:\s*([^?:]+)", expression)
        return branches is not None and all(
            _literal(branch.strip()) in _RUNNERS for branch in branches.groups()
        )

    def module_script_filename(self, expression: str, before: int) -> str | None:
        expression, before = self.expression(expression, before)
        arguments = self.call(expression, "path", {"join", "resolve"})
        if arguments is None or len(arguments) != 2:
            return None
        filename_expr, _ = self.expression(arguments[1], before)
        filename = _literal(filename_expr)
        if (
            filename is None
            or filename.startswith("/")
            or ".." in filename.split("/")
            or _SCRIPT_FILENAME.fullmatch(filename) is None
        ):
            return None
        directory, before = self.expression(arguments[0], before)
        dir_args = self.call(directory, "path", {"dirname"})
        if dir_args is None or len(dir_args) != 1:
            return None
        url_path, _ = self.expression(dir_args[0], before)
        url_args = self.call(url_path, "url", {"fileURLToPath"})
        if url_args is None or len(url_args) != 1:
            return None
        return filename if re.fullmatch(r"import\s*\.\s*meta\s*\.\s*url", url_args[0]) else None

    def _shadowed(self, name: str) -> bool:
        return name in self.parameters or name in self.destructured

    def active_call(self, offset: int) -> bool:
        if not self._statement_start(offset):
            return False
        frames, parentheses = self._enclosing_brackets(offset)
        helper = None
        for frame in frames:
            if self.masked[frame] != "{":
                return False
            header = self.masked[max(0, frame - 180) : frame].rstrip()
            if _BLOCK_HEADER.search(header):
                continue
            close = max(0, frame - 180) + len(header) - 1
            opening = parentheses.get(close)
            if opening is None:
                return False
            start = max(0, opening - 180)
            header = self.masked[start:opening]
            if _CONDITIONAL_HEADER.search(header):
                continue
            function = _FUNCTION_HEADER.search(header)
            if (
                function is None
                or frame != frames[0]
                or not self._statement_start(start + function.start())
            ):
                return False
            helper = function[1]
        return helper is None or self._invoked_from_module(helper)

    def _invoked_from_module(self, helper: str) -> bool:
        if helper not in self.invoked_helpers:
            self.invoked_helpers[helper] = False
            if len(self.declarations[helper]) != 1 or self._shadowed(helper):
                return False
            invocations = re.finditer(
                rf"(?<![\w$.])(?:await\s+)?{re.escape(helper)}\s*\(", self.masked
            )
            for index, match in enumerate(invocations):
                if index == 32:
                    break
                if (
                    self._statement_start(match.start())
                    and not self._enclosing_brackets(match.start())[0]
                ):
                    self.invoked_helpers[helper] = True
                    break
        return self.invoked_helpers[helper]

    def _statement_start(self, offset: int) -> bool:
        start = max(self.masked.rfind(char, 0, offset) for char in "\n;{}") + 1
        if self.masked[start:offset].strip() not in {"", "await"}:
            return False
        return _DEFERRED_EXPRESSION.search(self.masked[max(0, offset - 180) : offset]) is None

    def _enclosing_brackets(self, offset: int) -> tuple[list[int], dict[int, int]]:
        frames = []
        parentheses = {}
        for index, char in enumerate(self.masked[:offset]):
            if char in "([{":
                frames.append(index)
            elif char in ")]}" and frames:
                opening = frames.pop()
                if char == ")" and self.masked[opening] == "(":
                    parentheses[index] = opening
        return frames, parentheses


def _literal(expression: str) -> str | None:
    match = _LITERAL.fullmatch(expression)
    return match[2] if match else None


def _parts(text: str, masked: str) -> list[str]:
    parts = []
    start = depth = 0
    for offset, char in enumerate(masked):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[start:offset].strip())
            start = offset + 1
    parts.append(text[start:].strip())
    return parts
