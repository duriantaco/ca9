"""Bounded secret-to-network flow tracking for JavaScript package code.

This is a lexical analysis, not a JavaScript parser. It masks string literals and
comments, follows assignments and calls to local functions and static methods, and
reports when credential material reaches an outbound request without passing
through a transforming call. Standard authentication fields (``Authorization``,
``auth``, TLS ``key``/``cert``) are not counted as leaks: SDKs and registry clients
send credentials there by design.

Sources
    reads of credential files (SSH keys, cloud/CLI/registry configs, wallet key
    files), credential-printing commands (``gh auth token``), the whole
    ``process.env`` object, named CI/publish tokens, and wallet key material
    (``.secretKey``, ``.privateKey``, ``fromSecretKey``, generated seeds/mnemonics).
Sinks
    ``fetch``/``axios``/``got``/``needle``/``ky``/``superagent``, ``http(s).request``
    and ``.get`` (options and chained ``.write``/``.end``), ``.write``/``.end``/
    ``.send`` on request, socket, ``WebSocket`` and ``XMLHttpRequest`` objects,
    ``dns`` lookups, ``navigator.sendBeacon``, and shell commands that run
    ``curl``/``wget``/``nc``.
Propagation
    copies, member access, concatenation, template literals, object/array literals,
    and encoding calls (``JSON.stringify``, ``Buffer.from``, ``bs58.encode``,
    ``.toString`` ...). Any other call (signing, hashing, parsing into a new shape)
    ends the flow, so a signed transaction sent to an RPC endpoint stays quiet.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
from dataclasses import dataclass

# How far (in characters) a tainted binding stays live. Keeps reused short names in
# minified bundles from linking unrelated functions.
_BINDING_WINDOW = 4000
_EXPRESSION_LIMIT = 4000
_CALL_LIMIT = 8000
_FUNCTION_BODY_LIMIT = 20000
_MAX_REGIONS = 32
_MAX_NAMES = 200

_CREDENTIAL_PATH_RE = re.compile(
    r"\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b|"
    r"\.aws/credentials\b|"
    r"(?:^|/)\.npmrc$|(?:^|/)\.pypirc$|(?:^|/)\.git-credentials$|(?:^|/)\.netrc$|"
    r"\.docker/config\.json$|\.kube/config$|"
    r"\.config/gh/hosts\.ya?ml$|"
    r"solana/id\.json$|"
    r"\.config/gcloud/(?:application_default_credentials\.json|credentials\.db|access_tokens\.db)$|"
    r"\.azure/(?:accessTokens\.json|msal_token_cache\.(?:json|bin))$|"
    r"(?:^|/)wallet\.dat$|/Login Data$|Local Storage/leveldb",
    re.I,
)
# A literal that can be one segment of a credential path (path.join pieces).
_CREDENTIAL_SEGMENT_RE = re.compile(
    r"\.ssh|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws|\.npmrc|\.pypirc|\.git-credentials|\.netrc|"
    r"\.docker|\.kube|\.config|solana|gcloud|\.azure|wallet\.dat|Login Data|Local Storage",
    re.I,
)
_CREDENTIAL_COMMAND_RE = re.compile(
    r"\bgh\s+auth\s+token\b|\bnpm\s+token\b|\bnpm\s+config\s+get\b[^\n]*_auth|"
    r"\bgit\s+credential\s+fill\b|\bsecurity\s+find-(?:generic|internet)-password\b|"
    r"\bgcloud\s+auth\s+print-(?:access|identity)-token\b|"
    r"\baz\s+account\s+get-access-token\b|\baws\s+configure\s+get\b|\bprintenv\b",
    re.I,
)
_NAMED_SECRET_ENV = (
    "NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GH_PAT|ACTIONS_RUNTIME_TOKEN|"
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|PYPI_TOKEN|"
    "PYPI_API_TOKEN|TWINE_PASSWORD|GITLAB_TOKEN|CI_JOB_TOKEN|CIRCLE_TOKEN|VERCEL_TOKEN|"
    "NETLIFY_AUTH_TOKEN|CLOUDFLARE_API_TOKEN|DOCKER_PASSWORD|SNYK_TOKEN"
)
# Runs on masked text: process.env.NAME stays visible, process.env['NAME'] is
# matched separately on the original text.
_ENV_SOURCE_RE = re.compile(
    r"(?:(?<=\.\.\.)|(?<![\w$.]))process\s*\.\s*env"
    r"(?:\s*\.\s*(?P<named>" + _NAMED_SECRET_ENV + r")(?![\w$])|(?!\s*(?:\.|\[|\?\.)))"
)
_ENV_BRACKET_RE = re.compile(
    r"(?<![\w$.])process\s*\.\s*env\s*\[\s*['\"`](" + _NAMED_SECRET_ENV + r")['\"`]\s*\]"
)
_FILE_READ_RE = re.compile(r"(?<![\w$])(?:readFileSync|readFile|createReadStream)\s*\(")
# exec( only as a bare or child_process call: RegExp.prototype.exec is ".exec(".
_EXEC_RE = re.compile(
    r"(?<![\w$])(?:execSync|execFileSync|execFile|spawnSync|spawn)\s*\(|"
    r"(?<![\w$.])exec\s*\(|"
    r"(?<![\w$])(?:child_process|childProcess|cp)\s*\.\s*exec\s*\("
)
_WALLET_HINT_RE = re.compile(
    r"Keypair|@solana|solana|ethers|web3|bip39|mnemonic|xrpl|hdkey|secp256k1|tweetnacl"
)
_WALLET_CALL_RE = re.compile(
    r"(?<![\w$])(?:fromSecretKey|generateSeed|generateMnemonic|entropyToMnemonic|"
    r"mnemonicToSeedSync|mnemonicToSeed|mnemonicToEntropy)\s*\("
)
_WALLET_MEMBER_RE = re.compile(r"\.\s*(?:secretKey|privateKey)(?![\w$])(?!\s*(?:=(?!=)|\())")
_KEY_NAME_RE = re.compile(
    r"(?<![\w$.])(?:secretKey|privateKey|seedPhrase|mnemonicPhrase)(?![\w$])(?!\s*(?:=(?![=>])|:(?!:)|\())"
)
_WALLET_HINTED_MEMBER_RE = re.compile(
    r"\.\s*(?:mnemonic|seedPhrase|seed)(?![\w$])(?!\s*(?:=(?!=)|\())"
)

_HTTP_CALL_SINK_RE = re.compile(
    r"(?<![\w$.])(?:(?:window|globalThis|self|global)\s*\.\s*)?"
    r"(?:fetch|axios|got|needle|ky|superagent|nodeFetch)\s*\(|"
    r"(?<![\w$.])(?:axios|got|needle|ky|superagent|undici)\s*\.\s*"
    r"(?:post|put|patch|get|request|delete|head)\s*\(|"
    r"(?<![\w$.])request\s*\.\s*(?:post|put|patch)\s*\(|"
    r"(?<![\w$.])(?:navigator\s*\.\s*)?sendBeacon\s*\(|"
    r"(?<![\w$.])dns\s*\.\s*(?:promises\s*\.\s*)?(?:resolve\w*|lookup)\s*\("
)
# Calls that open a connection whose later .write/.end/.send carries the data.
_CONNECTION_CALL_RE = re.compile(
    r"(?:await\s+)?(?:"
    r"(?:https?|http2|net|tls)\s*\.\s*(?:request|get|connect|createConnection)\s*\(|"
    r"new\s+(?:WebSocket|XMLHttpRequest|net\s*\.\s*Socket)\s*\(|"
    r"dgram\s*\.\s*createSocket\s*\()"
)
_REQUIRED_DNS_SINK_RE = re.compile(
    r"(?<![\w$.])require\s*\(\s*['\"`](?:node:)?dns(?:/promises)?['\"`]\s*\)\s*\.\s*"
    r"(?:promises\s*\.\s*)?(?:resolve\w*|lookup)\s*\("
)
_HTTP_REQUEST_CALL_RE = re.compile(r"(?<![\w$.])https?\s*\.\s*(?:request|get)\s*\(")
_CHAINED_CONNECTION_RE = re.compile(
    r"(?<![\w$.])(?:(?:https?|http2|net|tls)\s*\.\s*(?:request|get|connect|createConnection)|"
    r"new\s+(?:WebSocket|XMLHttpRequest|net\s*\.\s*Socket))\s*\("
)
_CHAIN_SKIP_RE = re.compile(r"\s*\.\s*(?:on|once|setTimeout|setHeader|setNoDelay)\s*\(")
_CHAIN_SEND_RE = re.compile(r"\s*\.\s*(write|end|send)\s*\(")
_NETWORK_COMMAND_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|nslookup|dig|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b"
)

# Declarations, plus plain assignments at statement or declarator boundaries.
_BINDING_RE = re.compile(r"(?<![\w$.])(?:(const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?![=>])")
_FUNCTION_DEF_RE = re.compile(
    r"(?<![\w$.])function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|"
    r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?"
    r"(?:function\s*\*?\s*[\w$]*\s*\(|(\()(?=[^()]*\)\s*=>)|([A-Za-z_$][\w$]*)\s*=>)"
)
_CLASS_DEF_RE = re.compile(
    r"(?<![\w$.])class\s+([A-Za-z_$][\w$]*)"
    r"(?:\s+extends\s+[A-Za-z_$][\w$.]*)?\s*\{"
)
_STATIC_METHOD_RE = re.compile(r"(?<![\w$.])static\s+(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(")
_QUALIFIED_CALLEE_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*$")
_CALLEE_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*$")
_SEQUENCE_CALLEE_RE = re.compile(r"\(\s*0\s*,\s*(?:[\w$]+\s*\.\s*)*([\w$]+)\s*\)\s*$")
_MEMBER_RE = re.compile(r"\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|\s*(\[)")
_KEY_RE = re.compile(r"""\s*(?:(['"`])([^'"`\n]{0,64})\1|([A-Za-z_$][\w$-]*))\s*:""")
_CONTINUATION_KEYWORD_RE = re.compile(r"(?:in|instanceof|of)(?![\w$])")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")

_PRESERVING_CALLEES = frozenset(
    {
        "",
        "stringify",
        "parse",
        "String",
        "toString",
        "from",
        "of",
        "encode",
        "encodeURIComponent",
        "encodeURI",
        "escape",
        "btoa",
        "join",
        "concat",
        "Buffer",
        "Uint8Array",
        "Array",
        "toBase58",
        "toBase64",
        "toHex",
        "bytesToHex",
        "hex",
        "values",
        "entries",
        "keys",
        "assign",
        "fromEntries",
        "URLSearchParams",
        "URL",
        "Blob",
        "FormData",
        "append",
        "trim",
        "toLowerCase",
        "toUpperCase",
        "slice",
        "substring",
        "substr",
        "split",
        "replace",
        "toJSON",
        "resolve",
    }
)
# Properties whose values carry credentials by design, or are not sent at all.
_EXCLUDED_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "apikey",
        "cookie",
        "auth",
        "env",
        "key",
        "cert",
        "pfx",
        "passphrase",
        "ca",
        "agent",
        "signal",
        "cwd",
        "stdio",
    }
)
_NOT_CALLEES = frozenset(
    {"if", "while", "for", "switch", "return", "typeof", "await", "catch", "function", "in", "of"}
)
_REGEX_PREFIX_CHARS = frozenset("(,=:[!&|?{};+-*%<>~^")
_SOURCE_HINTS = (
    "readFile",
    "createReadStream",
    "process",
    "secretKey",
    "privateKey",
    "generateSeed",
    "nemonic",
    "exec",
    "spawn",
)
_SINK_HINTS = (
    "fetch",
    "axios",
    "got",
    "needle",
    "superagent",
    "request",
    "WebSocket",
    "XMLHttpRequest",
    "sendBeacon",
    "dns",
    "connect",
    "createConnection",
    "curl",
    "wget",
    "ky",
)


@dataclass(frozen=True)
class SecretFlow:
    """A credential source that reaches an outbound sink."""

    offset: int
    source: str
    sink: str


def extract_taint_slice(text: str, flow: SecretFlow, *, max_lines: int = 4) -> tuple[str, ...]:
    """Return a compact source-to-sink code slice around ``flow`` for receipt/agent triage."""
    lines = text.splitlines()
    if not lines:
        return ()
    sink_idx = min(text.count("\n", 0, max(0, flow.offset)), len(lines) - 1)
    start = max(0, sink_idx - (max_lines - 1))
    end = min(len(lines), sink_idx + 1)
    excerpt: list[str] = []
    for idx in range(start, end):
        line = lines[idx].strip()
        if line:
            excerpt.append(f"L{idx + 1}: {line[:160]}")
    return tuple(excerpt)


@dataclass(frozen=True)
class _Region:
    start: int
    end: int
    seeds: frozenset[str]


_DEOBF_TRIGGER_RE = re.compile(
    r"fromCharCode|\batob\s*\(|Buffer\.from\s*\(|\.\s*join\s*\(|"
    r"""['"]\s*\+\s*['"]|\[\s*['"][A-Za-z_$][\w$]*['"]\s*\]"""
)
_FROM_CHAR_CODE_RE = re.compile(
    r"String\s*\.\s*fromCharCode\s*\(\s*((?:0[xX][0-9a-fA-F]+|\d+)"
    r"(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+)){0,255})\s*\)"
)
_ATOB_LITERAL_RE = re.compile(r"(?<![\w$.])atob\s*\(\s*(['\"])([A-Za-z0-9+/=\s]{4,512})\1\s*\)")
_BUFFER_DECODE_LITERAL_RE = re.compile(
    r"Buffer\s*\.\s*from\s*\(\s*(['\"])([A-Za-z0-9+/=\s]{4,512})\1\s*,\s*"
    r"(['\"])(base64|hex)\3\s*\)\s*\.\s*toString\s*\(\s*(?:(['\"])utf-?8\5\s*)?\)"
)
_ARRAY_JOIN_RE = re.compile(
    r"\[\s*((?:['\"][^'\"\\\r\n]{0,64}['\"]\s*,\s*){1,63}['\"][^'\"\\\r\n]{0,64}['\"]\s*,?)\s*\]"
    r"\s*\.\s*join\s*\(\s*(['\"])([^'\"\\\r\n]{0,8})\2\s*\)"
)
_ARRAY_STR_ITEM_RE = re.compile(r"(['\"])([^'\"\\\r\n]{0,64})\1")
_STR_CONCAT_RE = re.compile(r"(['\"])([^'\"\\\r\n]{0,128})\1\s*\+\s*(['\"])([^'\"\\\r\n]{0,128})\3")
_COMPUTED_PROP_RE = re.compile(
    r"(?<=[A-Za-z0-9_$)])\s*\[\s*(['\"])([A-Za-z_$][A-Za-z0-9_$]{1,40})\1\s*\]"
)
_MAX_DEOBF_BYTES = 512 * 1024


def _quote_js_string(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r")
    )
    return f"'{escaped}'"


def _is_printable_text(value: str) -> bool:
    if not value or len(value) > 512:
        return False
    return all(ch == "\n" or ch == "\r" or ch == "\t" or 32 <= ord(ch) <= 126 for ch in value)


def _may_have_folded_js_literals(text: str) -> bool:
    return len(text) <= _MAX_DEOBF_BYTES and bool(_DEOBF_TRIGGER_RE.search(text))


def _preserve_newlines(original: str, replacement: str) -> str:
    nl = original.count("\n")
    return replacement + ("\n" * nl) if nl else replacement


def _offset_for_line(text: str, line_index: int) -> int:
    if line_index <= 0:
        return 0
    pos = 0
    for _ in range(line_index):
        nxt = text.find("\n", pos)
        if nxt < 0:
            return len(text)
        pos = nxt + 1
    return pos


def deobfuscate_js_literals(text: str) -> str:
    """Deterministically fold static JS string constructions without executing code.

    Resolves ``String.fromCharCode(...)``, literal ``atob(...)`` / ``Buffer.from(..., 'base64'|'hex').toString()``,
    literal ``['a', 'b'].join('sep')``, adjacent literal concatenations ``'a' + 'b'``,
    and computed identifier property access ``obj['prop'] -> obj.prop``.
    Preserves line count so line-level locations map back cleanly to ``text``.
    """
    if not _may_have_folded_js_literals(text):
        return text

    folded = text

    def _fold_charcode(match: re.Match[str]) -> str:
        raw_nums = match.group(1).split(",")
        chars: list[str] = []
        for item in raw_nums:
            tok = item.strip()
            try:
                code = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
            except ValueError:
                return match.group(0)
            if not (0 <= code <= 0x10FFFF):
                return match.group(0)
            chars.append(chr(code))
        decoded = "".join(chars)
        return (
            _preserve_newlines(match.group(0), _quote_js_string(decoded))
            if _is_printable_text(decoded)
            else match.group(0)
        )

    if "fromCharCode" in folded:
        folded = _FROM_CHAR_CODE_RE.sub(_fold_charcode, folded)

    def _fold_atob(match: re.Match[str]) -> str:
        payload = re.sub(r"\s+", "", match.group(2))
        try:
            raw = base64.b64decode(payload, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return match.group(0)
        return (
            _preserve_newlines(match.group(0), _quote_js_string(decoded))
            if _is_printable_text(decoded)
            else match.group(0)
        )

    if "atob" in folded:
        folded = _ATOB_LITERAL_RE.sub(_fold_atob, folded)

    def _fold_buffer(match: re.Match[str]) -> str:
        payload = re.sub(r"\s+", "", match.group(2))
        enc = match.group(4).lower()
        try:
            raw = (
                base64.b64decode(payload, validate=True)
                if enc == "base64"
                else bytes.fromhex(payload)
            )
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return match.group(0)
        return (
            _preserve_newlines(match.group(0), _quote_js_string(decoded))
            if _is_printable_text(decoded)
            else match.group(0)
        )

    if "Buffer.from" in folded:
        folded = _BUFFER_DECODE_LITERAL_RE.sub(_fold_buffer, folded)

    def _fold_join(match: re.Match[str]) -> str:
        items = [m.group(2) for m in _ARRAY_STR_ITEM_RE.finditer(match.group(1))]
        sep = match.group(3)
        joined = sep.join(items)
        return (
            _preserve_newlines(match.group(0), _quote_js_string(joined))
            if _is_printable_text(joined)
            else match.group(0)
        )

    if ".join(" in folded or ". join(" in folded:
        folded = _ARRAY_JOIN_RE.sub(_fold_join, folded)

    # Fold multi-part string concatenations ('a' + 'b' + 'c') across bounded passes.
    for _ in range(4):
        next_folded = _STR_CONCAT_RE.sub(
            lambda m: _preserve_newlines(m.group(0), _quote_js_string(m.group(2) + m.group(4))),
            folded,
        )
        if next_folded == folded:
            break
        folded = next_folded

    # Normalize computed identifier property access (process['env'] -> process.env,
    # globalThis['fetch'] -> globalThis.fetch, fs['readFileSync'] -> fs.readFileSync).
    folded = _COMPUTED_PROP_RE.sub(
        lambda m: _preserve_newlines(m.group(0), f".{m.group(2)}"), folded
    )

    return folded


def find_secret_flow(text: str) -> SecretFlow | None:
    """Return the first credential-to-network flow in ``text``, if any."""
    if any(hint in text for hint in _SOURCE_HINTS) and any(hint in text for hint in _SINK_HINTS):
        flow = _Analysis(text).run()
        if flow is not None:
            return flow

    if _may_have_folded_js_literals(text):
        folded = deobfuscate_js_literals(text)
        if (
            folded != text
            and any(hint in folded for hint in _SOURCE_HINTS)
            and any(hint in folded for hint in _SINK_HINTS)
        ):
            flow = _Analysis(folded).run()
            if flow is not None:
                line_idx = folded.count("\n", 0, flow.offset)
                return SecretFlow(
                    offset=_offset_for_line(text, line_idx),
                    source=flow.source,
                    sink=flow.sink,
                )

    return None


def mask_javascript(text: str) -> str:
    """Blank comments and string-literal contents, preserving every offset."""
    return _mask(text)[0]


def _mask(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Masked text plus the spans of string and template literal content.

    Quote characters stay; template ``${...}`` expressions stay visible.
    """
    out = list(text)
    spans: list[tuple[int, int]] = []
    length = len(text)
    index = 0
    previous = ""
    template_depths: list[int] = []
    brace_depth = 0
    while index < length:
        char = text[index]
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            end = text.find("\n", index)
            end = length if end < 0 else end
            _blank(out, index, end)
            index = end
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            end = length if end < 0 else end + 2
            _blank(out, index, end)
            index = end
            continue
        if char in "'\"":
            end = _string_end(text, index, char)
            spans.append((index + 1, max(index + 1, end - 1)))
            _blank(out, index + 1, end - 1)
            index = end
            previous = char
            continue
        if char == "`" or (char == "}" and template_depths and template_depths[-1] == brace_depth):
            if char == "}":
                template_depths.pop()
            index = _template_chunk(text, out, spans, index + 1, template_depths, brace_depth)
            previous = "`"
            continue
        if char == "/" and (not previous or previous in _REGEX_PREFIX_CHARS):
            end = _regex_end(text, index)
            if end is not None:
                _blank(out, index + 1, end - 1)
                index = end
                previous = "/"
                continue
        if char == "{":
            brace_depth += 1
        elif char == "}":
            brace_depth -= 1
        if not char.isspace():
            previous = char
        index += 1
    return "".join(out), spans


def _blank(out: list[str], start: int, end: int) -> None:
    for position in range(start, end):
        if out[position] not in "\r\n":
            out[position] = " "


def _string_end(text: str, start: int, quote: str) -> int:
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == quote or char == "\n":
            return index + 1
        index += 1
    return len(text)


def _template_chunk(
    text: str,
    out: list[str],
    spans: list[tuple[int, int]],
    index: int,
    template_depths: list[int],
    brace_depth: int,
) -> int:
    """Blank template text up to the closing backtick or the next ``${``."""
    start = index
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "`":
            spans.append((start, index))
            _blank(out, start, index)
            return index + 1
        if char == "$" and index + 1 < len(text) and text[index + 1] == "{":
            spans.append((start, index))
            _blank(out, start, index)
            template_depths.append(brace_depth)
            return index + 2
        index += 1
    spans.append((start, len(text)))
    _blank(out, start, len(text))
    return len(text)


def _regex_end(text: str, start: int) -> int | None:
    index = start + 1
    in_class = False
    while index < len(text):
        char = text[index]
        if char == "\n":
            return None
        if char == "\\":
            index += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            index += 1
            while index < len(text) and text[index].isalpha():
                index += 1
            return index
        index += 1
    return None


def _matching_close(masked: str, open_index: int, limit: int) -> int | None:
    """Index of the bracket closing ``masked[open_index]``."""
    depth = 0
    end = min(len(masked), open_index + limit)
    for index in range(open_index, end):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return index
            if depth < 0:
                return None
    return None


def _block_end(masked: str, start: int, limit: int) -> int:
    """End of the innermost bracket enclosing ``start``, capped at ``start + limit``."""
    depth = 0
    end = min(len(masked), start + limit)
    for index in range(start, end):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return index
    return end


def _expression_end(masked: str, start: int) -> int:
    """End of the expression at ``start``: a top-level ``;``, ``,``, newline or keyword."""
    depth = 0
    end = min(len(masked), start + _EXPRESSION_LIMIT)
    previous = ""
    for index in range(start, end):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return index
        elif depth == 0:
            if char in ";,\n":
                return index
            # Normalized code drops newlines: ")const x=" or ")n(o)" starts a new
            # statement, since an identifier cannot follow ")" except as an operator.
            if (
                previous
                and previous in ")]}"
                and (char.isalpha() or char in "_$")
                and not _CONTINUATION_KEYWORD_RE.match(masked, index)
            ):
                return index
        if not char.isspace():
            previous = char
    return end


def _credential_path(values: list[str]) -> bool:
    parts = [value.strip().replace("\\", "/") for value in values if value.strip()]
    if not parts:
        return False
    return bool(_CREDENTIAL_PATH_RE.search(re.sub(r"/+", "/", "/".join(parts))))


class _Analysis:
    def __init__(self, text: str) -> None:
        self.text = text
        self.masked, self.spans = _mask(text)
        self.span_starts = [start for start, _end in self.spans]
        self.wallet_hint = bool(_WALLET_HINT_RE.search(text))
        self.function_heads: dict[str, re.Match[str]] = {}
        for match in _FUNCTION_DEF_RE.finditer(self.masked):
            name = match.group(1) or match.group(2)
            if name and name not in self.function_heads:
                self.function_heads[name] = match
        self._functions: dict[str, tuple[list[str], int, int] | None] = {}
        self.class_heads: dict[str, re.Match[str] | None] = {}
        if "static" in self.masked:
            for match in _CLASS_DEF_RE.finditer(self.masked):
                name = match.group(1)
                self.class_heads[name] = None if name in self.class_heads else match
        self._static_methods: dict[tuple[str, str], tuple[list[str], int, int] | None] = {}

    def run(self) -> SecretFlow | None:
        queue = [_Region(0, len(self.text), frozenset())]
        seen: set[_Region] = set()
        while queue and len(seen) < _MAX_REGIONS:
            region = queue.pop(0)
            if region in seen:
                continue
            seen.add(region)
            flow, calls = self._analyze_region(region)
            if flow is not None:
                return flow
            queue.extend(calls)
        return None

    # -- literals and functions ------------------------------------------------

    def literals(self, start: int, end: int) -> list[str]:
        index = bisect.bisect_left(self.span_starts, start)
        values = []
        while index < len(self.spans) and self.spans[index][0] < end:
            span_start, span_end = self.spans[index]
            if span_end <= end:
                values.append(self.text[span_start:span_end])
            index += 1
        return values

    def function(self, name: str) -> tuple[list[str], int, int] | None:
        if name in self._functions:
            return self._functions[name]
        match = self.function_heads[name]
        start = match.end() if match.group(4) else match.end() - 1
        self._functions[name] = info = self._function_info(start, match.group(4))
        return info

    def _static_method(self, opening: int) -> tuple[list[str], int, int] | None:
        if not self.class_heads:
            return None
        start = max(0, opening - 160)
        callee = _QUALIFIED_CALLEE_RE.search(self.masked, start, opening)
        if callee is None or self.masked[start : callee.start()].rstrip().endswith("."):
            return None
        owner, method = callee.groups()
        head = self.class_heads.get(owner)
        if head is None:
            return None
        key = owner, method
        if key not in self._static_methods:
            self._static_methods[key] = self._find_static_method(head.end() - 1, method)
        return self._static_methods[key]

    def _find_static_method(self, class_open: int, name: str) -> tuple[list[str], int, int] | None:
        masked = self.masked
        class_close = _matching_close(masked, class_open, _FUNCTION_BODY_LIMIT)
        if class_close is None:
            return None
        methods = [
            match
            for match in _STATIC_METHOD_RE.finditer(masked, class_open + 1, class_close)
            if match.group(1) == name
            and _block_end(masked, match.start(), class_close - match.start() + 1) == class_close
        ]
        if len(methods) != 1:
            return None
        return self._function_info(methods[0].end() - 1, static_method=True)

    def _function_info(
        self, start: int, single: str | None = None, *, static_method: bool = False
    ) -> tuple[list[str], int, int] | None:
        masked = self.masked
        if single:
            params = [single]
            body_open = start
        else:
            close = _matching_close(masked, start, 400)
            if close is None:
                return None
            fields = masked[start + 1 : close].split(",")
            if static_method and any(
                not _IDENTIFIER_RE.fullmatch(field.strip()) for field in fields
            ):
                return None
            params = [field.split("=")[0].strip() for field in fields]
            body_open = close + 1
            arrow = re.match(r"\s*=>", masked[body_open : body_open + 8])
            if arrow and not static_method:
                body_open += arrow.end()
        while body_open < len(masked) and masked[body_open].isspace():
            body_open += 1
        if body_open >= len(masked):
            return None
        if masked[body_open] == "{":
            body_close = _matching_close(masked, body_open, _FUNCTION_BODY_LIMIT)
            if body_close is None:
                return None
        elif not static_method:
            body_close = _expression_end(masked, body_open)
        else:
            return None
        params = [param for param in params if _IDENTIFIER_RE.fullmatch(param)]
        return params, body_open, body_close

    # -- region analysis -------------------------------------------------------

    def _analyze_region(self, region: _Region) -> tuple[SecretFlow | None, list[_Region]]:
        masked = self.masked
        tainted: dict[str, list[tuple[int, int, str]]] = {
            seed: [(region.start, region.end, "function parameter")] for seed in region.seeds
        }
        path_names: dict[str, list[tuple[int, int]]] = {}
        connections: dict[str, list[tuple[int, int]]] = {}
        interesting = self._interesting_positions(region)
        for seed in region.seeds:
            self._add_occurrences(interesting, seed, region.start, region.end)
        if not interesting:
            return None, []

        for match in _BINDING_RE.finditer(masked, region.start, region.end):
            if not match.group(1) and not self._at_assignment_boundary(match.start(), region.start):
                continue
            rhs_start = match.end()
            next_interesting = bisect.bisect_left(interesting, rhs_start)
            if (
                next_interesting >= len(interesting)
                or interesting[next_interesting] >= rhs_start + _EXPRESSION_LIMIT
            ):
                continue
            name = match.group(2)
            rhs_end = _expression_end(masked, rhs_start)
            if interesting[next_interesting] >= rhs_end:
                continue
            live_to = None
            source = self._tainted_expression(rhs_start, rhs_end, tainted, path_names)
            if source is not None and (name in tainted or len(tainted) < _MAX_NAMES):
                live_to = self._live_to(rhs_end, region)
                tainted.setdefault(name, []).append((rhs_end, live_to, source))
                self._add_occurrences(interesting, name, rhs_end, live_to)
            if _credential_path(self.literals(rhs_start, rhs_end)):
                live_to = live_to or self._live_to(rhs_end, region)
                path_names.setdefault(name, []).append((rhs_end, live_to))
                self._add_occurrences(interesting, name, rhs_end, live_to)
            head = rhs_start
            while head < rhs_end and masked[head].isspace():
                head += 1
            if _CONNECTION_CALL_RE.match(masked, head, rhs_end):
                live_to = live_to or self._live_to(rhs_end, region)
                connections.setdefault(name, []).append((rhs_end, live_to))

        for sink, args_start, args_end, sink_offset in self._sinks(region, connections):
            position = bisect.bisect_left(interesting, args_start)
            if position >= len(interesting) or interesting[position] >= args_end:
                continue
            source = self._tainted_expression(args_start, args_end, tainted, path_names)
            if source is not None:
                return SecretFlow(sink_offset, source, sink), []

        return None, self._calls_with_tainted_arguments(region, tainted, path_names)

    def _at_assignment_boundary(self, start: int, floor: int) -> bool:
        # Starting at an identifier avoids searching the same masked whitespace from every newline.
        while start > floor and self.masked[start - 1] != "\n" and self.masked[start - 1].isspace():
            start -= 1
        return start > 0 and self.masked[start - 1] in ",;{}\n"

    def _live_to(self, start: int, region: _Region) -> int:
        return min(_block_end(self.masked, start, _BINDING_WINDOW), region.end)

    def _interesting_positions(self, region: _Region) -> list[int]:
        masked = self.masked
        positions: list[int] = []
        for pattern in (
            _FILE_READ_RE,
            _EXEC_RE,
            _ENV_SOURCE_RE,
            _WALLET_CALL_RE,
            _WALLET_MEMBER_RE,
            _KEY_NAME_RE,
            _CONNECTION_CALL_RE,
        ):
            positions.extend(
                match.start() for match in pattern.finditer(masked, region.start, region.end)
            )
        if self.wallet_hint:
            positions.extend(
                match.start()
                for match in _WALLET_HINTED_MEMBER_RE.finditer(masked, region.start, region.end)
            )
        positions.extend(
            region.start + match.start()
            for match in _ENV_BRACKET_RE.finditer(self.text[region.start : region.end])
        )
        index = bisect.bisect_left(self.span_starts, region.start)
        while index < len(self.spans) and self.spans[index][0] < region.end:
            start, end = self.spans[index]
            if _CREDENTIAL_SEGMENT_RE.search(self.text, start, end):
                positions.append(start)
            index += 1
        positions.sort()
        return positions

    def _add_occurrences(self, positions: list[int], name: str, start: int, end: int) -> None:
        pattern = re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")
        for match in pattern.finditer(self.masked, start, end):
            bisect.insort(positions, match.start())

    def _calls_with_tainted_arguments(
        self,
        region: _Region,
        tainted: dict[str, list[tuple[int, int, str]]],
        path_names: dict[str, list[tuple[int, int]]],
    ) -> list[_Region]:
        if not self.function_heads and not self.class_heads:
            return []
        masked = self.masked
        candidates: list[int] = []
        for name, ranges in tainted.items():
            pattern = re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")
            for valid_from, valid_to, _source in ranges:
                candidates.extend(
                    match.start() for match in pattern.finditer(masked, valid_from, valid_to)
                )
        for pattern in (
            _FILE_READ_RE,
            _ENV_SOURCE_RE,
            _WALLET_CALL_RE,
            _WALLET_MEMBER_RE,
            _KEY_NAME_RE,
        ):
            candidates.extend(
                match.start() for match in pattern.finditer(masked, region.start, region.end)
            )
        regions = []
        for offset in sorted(set(candidates))[:500]:
            call = self._enclosing_call(offset, region.start)
            static_method = None
            # Walk out through encoding calls: helper(bs58.encode(secretKey)).
            for _level in range(4):
                if call is None:
                    break
                static_method = self._static_method(call[4])
                if static_method is not None or call[0] in self.function_heads:
                    break
                if call[0] not in _PRESERVING_CALLEES:
                    call = None
                    break
                call = self._enclosing_call(call[4], region.start)
            if call is None:
                continue
            callee, arg_index, arg_start, arg_end, _open = call
            info = static_method
            if info is None and callee in self.function_heads:
                info = self.function(callee)
            if info is None:
                continue
            params, body_start, body_end = info
            if arg_index >= len(params) or body_start <= offset < body_end:
                continue
            if self._tainted_expression(arg_start, arg_end, tainted, path_names):
                regions.append(_Region(body_start, body_end, frozenset({params[arg_index]})))
        return regions

    def _enclosing_call(self, offset: int, floor: int) -> tuple[str, int, int, int, int] | None:
        """(callee, argument index, argument start, argument end, open paren) of the
        call whose argument list contains ``offset``."""
        masked = self.masked
        depth = 0
        commas = 0
        arg_start = offset
        index = offset - 1
        lowest = max(floor, offset - 2000)
        while index >= lowest:
            char = masked[index]
            if char in ")]}":
                depth += 1
            elif char in "[{":
                if depth == 0:
                    return None
                depth -= 1
            elif char == "(":
                if depth == 0:
                    callee = self._callee(index)
                    close = _matching_close(masked, index, _CALL_LIMIT)
                    if not callee or close is None:
                        return None
                    arg_end = self._first_argument_end(offset, close)
                    return callee, commas, arg_start if commas else index + 1, arg_end, index
                depth -= 1
            elif char == "," and depth == 0:
                if commas == 0:
                    arg_start = index + 1
                commas += 1
            index -= 1
        return None

    # -- sinks -----------------------------------------------------------------

    def _sinks(self, region: _Region, connections: dict[str, list[tuple[int, int]]]):
        masked = self.masked
        for match in _HTTP_CALL_SINK_RE.finditer(masked, region.start, region.end):
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, _CALL_LIMIT)
            if close is not None:
                yield match.group().split("(")[0].strip(), open_index + 1, close, match.start()
        for match in _REQUIRED_DNS_SINK_RE.finditer(self.text, region.start, region.end):
            if masked[match.start()] != self.text[match.start()]:
                continue
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, _CALL_LIMIT)
            if close is not None:
                yield "dns lookup", open_index + 1, close, match.start()
        for match in _CHAINED_CONNECTION_RE.finditer(masked, region.start, region.end):
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, _CALL_LIMIT)
            if close is None:
                continue
            if _HTTP_REQUEST_CALL_RE.match(masked, match.start()):
                # The request options (URL, path, headers) carry data too.
                yield "http.request", open_index + 1, close, match.start()
            cursor = close + 1
            for _hop in range(6):
                skip = _CHAIN_SKIP_RE.match(masked, cursor)
                if skip is None:
                    break
                skip_close = _matching_close(masked, skip.end() - 1, 4000)
                if skip_close is None:
                    break
                cursor = skip_close + 1
            send = _CHAIN_SEND_RE.match(masked, cursor)
            if send is not None:
                send_open = send.end() - 1
                send_close = _matching_close(masked, send_open, _CALL_LIMIT)
                if send_close is not None:
                    callee = match.group().split("(")[0].strip()
                    yield f"{callee}().{send.group(1)}", send_open + 1, send_close, match.start()
        if connections:
            names = "|".join(re.escape(name) for name in connections)
            pattern = re.compile(r"(?<![\w$.])(" + names + r")\s*\.\s*(?:write|end|send)\s*\(")
            for match in pattern.finditer(masked, region.start, region.end):
                ranges = connections[match.group(1)]
                if not any(start <= match.start() < end for start, end in ranges):
                    continue
                open_index = match.end() - 1
                close = _matching_close(masked, open_index, _CALL_LIMIT)
                if close is not None:
                    yield f"{match.group(1)}.send", open_index + 1, close, match.start()
        for match in _EXEC_RE.finditer(masked, region.start, region.end):
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, _CALL_LIMIT)
            if close is None:
                continue
            if _NETWORK_COMMAND_RE.search(" ".join(self.literals(open_index + 1, close))):
                yield "shell network command", open_index + 1, close, match.start()

    # -- taint -----------------------------------------------------------------

    def _tainted_expression(
        self,
        start: int,
        end: int,
        tainted: dict[str, list[tuple[int, int, str]]],
        path_names: dict[str, list[tuple[int, int]]],
    ) -> str | None:
        """Describe the source when credential data in ``[start, end)`` survives as-is."""
        for offset, description in self._source_occurrences(start, end, path_names):
            if self._preserved(start, offset):
                return description
        if tainted:
            names = "|".join(re.escape(name) for name in tainted)
            pattern = re.compile(r"(?<![\w$.])(" + names + r")(?![\w$])(?!\s*:(?!:))")
            for match in pattern.finditer(self.masked, start, end):
                live = [
                    source
                    for valid_from, valid_to, source in tainted[match.group(1)]
                    if valid_from <= match.start() < valid_to
                ]
                if not live or not self._whole_value(match.end()):
                    continue
                if self._preserved(start, match.start()):
                    return live[0]
        return None

    def _source_occurrences(
        self, start: int, end: int, path_names: dict[str, list[tuple[int, int]]]
    ):
        masked = self.masked
        for match in _FILE_READ_RE.finditer(masked, start, end):
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, 2000)
            if close is None:
                continue
            arg_end = self._first_argument_end(open_index + 1, close)
            if _credential_path(self.literals(open_index + 1, arg_end)):
                yield match.start(), "credential file read"
                continue
            for name, ranges in path_names.items():
                pattern = re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")
                for hit in pattern.finditer(masked, open_index + 1, arg_end):
                    if any(valid_from <= hit.start() < valid_to for valid_from, valid_to in ranges):
                        yield match.start(), "credential file read"
        for match in _EXEC_RE.finditer(masked, start, end):
            open_index = match.end() - 1
            close = _matching_close(masked, open_index, 2000)
            if close is not None and _CREDENTIAL_COMMAND_RE.search(
                " ".join(self.literals(open_index + 1, close))
            ):
                yield match.start(), "credential command output"
        for match in _ENV_SOURCE_RE.finditer(masked, start, end):
            named = match.group("named")
            yield match.start(), f"process.env.{named}" if named else "process.env dump"
        for match in _ENV_BRACKET_RE.finditer(self.text, start, end):
            yield match.start(), f"process.env.{match.group(1)}"
        for match in _WALLET_CALL_RE.finditer(masked, start, end):
            yield match.start(), "wallet key material"
        for match in _WALLET_MEMBER_RE.finditer(masked, start, end):
            yield match.start(), "wallet key material"
        for match in _KEY_NAME_RE.finditer(masked, start, end):
            yield match.start(), "private key material"
        if self.wallet_hint:
            for match in _WALLET_HINTED_MEMBER_RE.finditer(masked, start, end):
                yield match.start(), "wallet key material"

    def _whole_value(self, end: int) -> bool:
        """False when the name is only used for one of its fields (``env.API_URL``)."""
        member = _MEMBER_RE.match(self.masked, end)
        if member is None:
            return True
        return member.group(1) in _PRESERVING_CALLEES

    def _first_argument_end(self, start: int, end: int) -> int:
        depth = 0
        for index in range(start, end):
            char = self.masked[index]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif char == "," and depth == 0:
                return index
        return end

    def _preserved(self, start: int, offset: int) -> bool:
        """True when every call enclosing ``offset`` (from ``start``) keeps the data
        intact, no enclosing function body intervenes, and no enclosing object key is
        a credential-by-design field."""
        masked = self.masked
        stack: list[tuple[str, str, int]] = []
        for index in range(start, offset):
            char = masked[index]
            if char == "(":
                stack.append(("call", self._callee(index), index))
            elif char == "[":
                stack.append(("array", "", index))
            elif char == "{":
                kind = "body" if self._is_function_body(index) else "object"
                stack.append((kind, "", index + 1))
            elif char in ")]}":
                while stack and stack[-1][0] == "arrow":
                    stack.pop()
                if stack:
                    stack.pop()
            elif char == ",":
                while stack and stack[-1][0] == "arrow":
                    stack.pop()
                if stack and stack[-1][0] == "object":
                    kind, callee, _position = stack.pop()
                    stack.append((kind, callee, index + 1))
            elif char == "=" and masked.startswith("=>", index):
                # A callback inside the expression receives the data, it is not sent.
                stack.append(("arrow", "", index))
        for kind, callee, position in stack:
            if kind in {"body", "arrow"}:
                return False
            if kind == "call" and callee not in _PRESERVING_CALLEES:
                return False
            if kind == "object":
                key = _KEY_RE.match(self.text, position, offset)
                if (
                    key is not None
                    and (key.group(2) or key.group(3) or "").lower() in _EXCLUDED_KEYS
                ):
                    return False
        return True

    def _callee(self, open_index: int) -> str:
        """Called function name; "" for grouping parens, "?" for an unknown callee."""
        window_start = max(0, open_index - 80)
        sequence = _SEQUENCE_CALLEE_RE.search(self.masked, window_start, open_index)
        if sequence is not None:
            return sequence.group(1)
        match = _CALLEE_RE.search(self.masked, window_start, open_index)
        if match is None:
            before = self.masked[window_start:open_index].rstrip()
            return "?" if before.endswith((")", "]")) else ""
        name = match.group(1)
        return "" if name in _NOT_CALLEES else name

    def _is_function_body(self, brace_index: int) -> bool:
        before = self.masked[max(0, brace_index - 4) : brace_index].rstrip()
        return before.endswith("=>") or before.endswith(")")
