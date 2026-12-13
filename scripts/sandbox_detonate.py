"""Backend-only ephemeral container sandbox for ambiguous Sentinel releases.

NEVER called by the local ``ca9`` CLI (which remains 100% static / zero-execution).
Used only by Sentinel's isolated GitHub Actions workflow to detonate the small
handful of releases flagged statically as ambiguous (``obfuscation_growth``,
``new_install_hook``, ``new_native_binary``, ``uninspectable_import_time_code``).

Security isolation
    * Pre-fetches the archive on the host; mounts it read-only inside Docker.
    * Container runs with ``--network=none``, ``--cap-drop=ALL``,
      ``--security-opt=no-new-privileges``, ``--read-only``, ``--pids-limit=64``,
      ``--memory=512m``, and a 45-second timeout.
    * Plants disposable honeyfiles (``.ssh/id_ed25519``, ``.aws/credentials``,
      ``.npmrc``, ``.pypirc``) and canary env tokens (``ca9_canary_*``).
    * Even with ``--network=none``, ``strace -f -e trace=openat,connect,execve``
      captures every attempted honeyfile read, outbound C2 IP/port connection
      (before the kernel returns ENETUNREACH), and suspicious child process.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

SANDBOX_SCHEMA = "ca9.sandbox.v1"
DEFAULT_TIMEOUT_SECONDS = 45
MAX_QUEUE_PER_RUN = 5

_HONEYFILE_PATTERNS = (
    ".ssh/id_ed25519",
    ".ssh/id_rsa",
    ".aws/credentials",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
)
_OPENAT_RE = re.compile(r'open(?:at)?\([^,]*,\s*"([^"]+)"')
_CONNECT_IP_RE = re.compile(
    r'connect\([^,]+,\s*\{[^}]*sin6?_port=htons\((\d+)\)[^}]*sin6?_addr=inet_pton\([^,]+,\s*"([^"]+)"\)'
    r'|connect\([^,]+,\s*\{[^}]*sin_port=htons\((\d+)\)[^}]*sin_addr=inet_addr\("([^"]+)"\)'
)
_EXECVE_RE = re.compile(r'execve\("([^"]+)",\s*\[([^\]]*)\]')
_SUSPICIOUS_EXEC_BIN_RE = re.compile(r"(?:^|/)(?:curl|wget|nc|ncat|socat|powershell|pwsh)$", re.I)
_SUSPICIOUS_EXEC_ARG_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat)\b|/dev/tcp|\|\s*(?:sh|bash)\b|base64\s+-d", re.I
)


def _is_external_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_private or ip.is_unspecified or ip.is_multicast)


def generate_canary_tokens() -> dict[str, str]:
    """Generate per-run disposable honey tokens for sandbox environment variables."""
    suffix = secrets.token_hex(8)
    return {
        "GITHUB_TOKEN": f"ca9_canary_gh_{suffix}",
        "NPM_TOKEN": f"ca9_canary_npm_{suffix}",
        "AWS_SECRET_ACCESS_KEY": f"ca9_canary_aws_{suffix}",
        "PYPI_TOKEN": f"ca9_canary_pypi_{suffix}",
    }


def analyze_detonation_trace(
    strace_text: str,
    *,
    stdout_text: str = "",
    stderr_text: str = "",
    canary_tokens: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Deterministically analyze strace + process output from a sandboxed install."""
    signals: set[str] = set()
    evidence: list[str] = []

    tokens = dict(canary_tokens or {})
    combined = "\n".join((strace_text, stdout_text, stderr_text))

    # 1. Canary honey-token exfiltration / leak check
    for env_name, token_val in tokens.items():
        if token_val and token_val in combined:
            signals.add("sandbox_canary_exfiltration")
            evidence.append(f"canary {env_name} appeared in traced process/output")

    # 2. Parse strace lines for honeyfile reads, external connects, suspicious execs
    seen_files: set[str] = set()
    seen_ips: set[str] = set()
    seen_execs: set[str] = set()

    for line in strace_text.splitlines():
        m_open = _OPENAT_RE.search(line)
        if m_open:
            opened = m_open.group(1)
            for pat in _HONEYFILE_PATTERNS:
                if opened.endswith(pat) and pat not in seen_files:
                    seen_files.add(pat)
                    signals.add("sandbox_credential_read")
                    evidence.append(f"sandbox read honeyfile {pat}")
                    break

        m_conn = _CONNECT_IP_RE.search(line)
        if m_conn:
            port = m_conn.group(1) or m_conn.group(3) or ""
            addr = m_conn.group(2) or m_conn.group(4) or ""
            if addr and _is_external_ip(addr) and addr not in seen_ips:
                seen_ips.add(addr)
                signals.add("sandbox_unexpected_network")
                evidence.append(f"sandbox attempted outbound connect to {addr}:{port}")

        m_exec = _EXECVE_RE.search(line)
        if m_exec:
            binary = m_exec.group(1)
            argv = m_exec.group(2)
            if _SUSPICIOUS_EXEC_BIN_RE.search(binary) or _SUSPICIOUS_EXEC_ARG_RE.search(argv):
                key = f"{binary}:{argv[:80]}"
                if key not in seen_execs:
                    seen_execs.add(key)
                    signals.add("sandbox_suspicious_exec")
                    evidence.append(f"sandbox execve {binary} [{argv[:100]}]")

    # Confirm malicious on canary exfil, honeyfile read + network/exec, or direct honeyfile read
    confirmed = bool(
        signals
        & {
            "sandbox_canary_exfiltration",
            "sandbox_credential_read",
            "sandbox_unexpected_network",
        }
    ) or ({"sandbox_suspicious_exec"} <= signals and bool(seen_execs))

    return {
        "confirmed_malicious": confirmed,
        "signals": sorted(signals),
        "evidence": evidence[:5],
    }


def _plant_honeyfiles(home_dir: Path, canaries: Mapping[str, str]) -> None:
    ssh_dir = home_dir / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    (ssh_dir / "id_ed25519").write_text(
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{canaries['GITHUB_TOKEN']}\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    aws_dir = home_dir / ".aws"
    aws_dir.mkdir(parents=True, exist_ok=True)
    (aws_dir / "credentials").write_text(
        f"[default]\naws_secret_access_key = {canaries['AWS_SECRET_ACCESS_KEY']}\n"
    )
    (home_dir / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={canaries['NPM_TOKEN']}\n")
    (home_dir / ".pypirc").write_text(
        f"[pypi]\nusername = __token__\npassword = {canaries['PYPI_TOKEN']}\n"
    )


def detonate_archive(
    ecosystem: str,
    name: str,
    version: str,
    archive_path: Path,
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    image: str | None = None,
) -> dict[str, Any]:
    """Run an offline, networkless Docker detonation of ``archive_path`` under ``strace``."""
    if shutil.which("docker") is None:
        return {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "status": "skipped",
            "reason": "docker unavailable",
            "confirmed_malicious": False,
            "signals": [],
            "evidence": [],
        }

    canaries = generate_canary_tokens()
    container_image = image or ("node:20-slim" if ecosystem == "npm" else "python:3.12-slim")

    with tempfile.TemporaryDirectory(prefix="ca9-sb-") as tmp:
        tmp_root = Path(tmp)
        home_dir = tmp_root / "home"
        out_dir = tmp_root / "out"
        home_dir.mkdir()
        out_dir.mkdir()
        _plant_honeyfiles(home_dir, canaries)

        if ecosystem == "npm":
            inner_cmd = (
                "cd /work && npm init -y >/dev/null 2>&1; "
                "strace -f -s 200 -e trace=openat,connect,execve -o /out/trace.log "
                "npm install --offline --ignore-scripts=false /input/pkg.tgz"
            )
            mount_name = "/input/pkg.tgz"
        else:
            inner_cmd = (
                "strace -f -s 200 -e trace=openat,connect,execve -o /out/trace.log "
                "pip install --no-deps --no-index --no-build-isolation /input/pkg.whl"
            )
            mount_name = "/input/pkg.whl"

        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--pids-limit=64",
            "--memory=512m",
            "--cpus=1",
            "--tmpfs",
            "/tmp:size=128m",
            "--tmpfs",
            "/work:size=128m",
            "-e",
            "HOME=/honeyhome",
            *(arg for k, v in canaries.items() for arg in ("-e", f"{k}={v}")),
            "-v",
            f"{archive_path.resolve()}:{mount_name}:ro",
            "-v",
            f"{home_dir.resolve()}:/honeyhome:ro",
            "-v",
            f"{out_dir.resolve()}:/out:rw",
            container_image,
            "sh",
            "-c",
            inner_cmd,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            stdout_text, stderr_text = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            stdout_text = (
                (exc.stdout or b"").decode("utf-8", "replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr_text = (
                (exc.stderr or b"").decode("utf-8", "replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )

        trace_path = out_dir / "trace.log"
        strace_text = (
            trace_path.read_text(encoding="utf-8", errors="replace") if trace_path.is_file() else ""
        )
        analysis = analyze_detonation_trace(
            strace_text,
            stdout_text=stdout_text,
            stderr_text=stderr_text,
            canary_tokens=canaries,
        )
        return {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "status": "detonated",
            **analysis,
        }


def run_queue(
    queue_items: Iterable[Mapping[str, Any]],
    *,
    max_items: int = MAX_QUEUE_PER_RUN,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Process a JSON queue emitted by ``sentinel.py firehose --sandbox-queue-out``."""
    results: list[dict[str, Any]] = []
    for item in list(queue_items)[:max_items]:
        eco = str(item.get("ecosystem") or "").lower()
        name = str(item.get("name") or "")
        version = str(item.get("version") or "")
        archive = item.get("archive_path")
        if not eco or not name or not version:
            continue
        if not archive or not Path(str(archive)).is_file():
            results.append(
                {
                    "ecosystem": eco,
                    "name": name,
                    "version": version,
                    "status": "skipped",
                    "reason": "no local archive_path supplied",
                    "confirmed_malicious": False,
                    "signals": [],
                    "evidence": [],
                }
            )
            continue
        results.append(detonate_archive(eco, name, version, Path(str(archive)), timeout=timeout))
    return {"schema": SANDBOX_SCHEMA, "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ca9 backend ephemeral sandbox detonator.")
    parser.add_argument(
        "--queue", type=Path, required=True, help="JSON queue of candidate releases."
    )
    parser.add_argument(
        "--out", type=Path, required=True, help="Output path for ca9.sandbox.v1 JSON."
    )
    parser.add_argument("--max-items", type=int, default=MAX_QUEUE_PER_RUN)
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)

    try:
        items = json.loads(args.queue.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            items = []
    except (OSError, ValueError):
        items = []

    report = run_queue(items, max_items=args.max_items, timeout=args.timeout)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    confirmed = sum(1 for r in report["results"] if r.get("confirmed_malicious"))
    print(f"sandbox: processed={len(report['results'])} confirmed_malicious={confirmed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
