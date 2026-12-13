"""Lightweight ETag-cached real-time delta alert feed (``ca9.alerts.v1``).

Consumes the compact ``alerts-recent.json`` file published every few minutes by
``ca9 sentinel`` (firehose + hourly runs + optional dynamic sandbox receipts).
Clients keep a 5-minute local cache and issue conditional ``If-None-Match``
requests with a tight 1.5-second timeout so coding-agent hooks stay fast,
fail-open on transient network errors, and stay 100% offline under ``--offline``.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from ca9.version_order import same_version

ALERTS_SCHEMA = "ca9.alerts.v1"
DEFAULT_ALERTS_URL = "https://raw.githubusercontent.com/duriantaco/ca9/feed/alerts-recent.json"
ALERTS_TTL_SECONDS = 300.0
ALERTS_TIMEOUT_SECONDS = 1.5
ALERTS_MAX_BYTES = 512 * 1024
ALERTS_CACHE_FILE = "alerts-recent.json"
ALERTS_META_FILE = "alerts-recent.meta.json"

# Custom fetcher signature: (url, etag, timeout) -> (status_code, new_etag, body_bytes)
AlertsFetcher = Callable[[str, str | None, float], tuple[int, str | None, bytes]]


def _default_alerts_dir(cache_dir: Path | None = None) -> Path:
    if cache_dir is not None:
        return Path(cache_dir)
    return Path(os.environ.get("CA9_CACHE_DIR", Path.home() / ".cache" / "ca9")).expanduser()


def _normalize_name(ecosystem: str, name: str) -> str:
    clean = name.strip()
    if ecosystem == "pypi":
        return canonicalize_name(clean)
    return clean.lower()


def _default_fetcher(url: str, etag: str | None, timeout: float) -> tuple[int, str | None, bytes]:
    headers = {"User-Agent": "ca9-realtime-alerts", "Accept": "application/json"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            new_etag = resp.headers.get("ETag")
            body = resp.read(ALERTS_MAX_BYTES + 1)
            if len(body) > ALERTS_MAX_BYTES:
                return 413, None, b""
            return status, new_etag, body
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, exc.headers.get("ETag") or etag, b""
        return exc.code, None, b""


def _atomic_write_text(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp_name, path)
        except Exception:
            with suppress(OSError):
                os.unlink(tmp_name)
    except OSError:
        pass


def _parse_alerts_doc(raw: bytes | str) -> list[dict[str, Any]] | None:
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        doc = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != ALERTS_SCHEMA:
        return None
    alerts = doc.get("alerts")
    if not isinstance(alerts, list):
        return None
    cleaned: list[dict[str, Any]] = []
    for item in alerts:
        if not isinstance(item, dict):
            continue
        eco = str(item.get("ecosystem") or "").lower()
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if eco not in {"npm", "pypi"} or not name or not version:
            continue
        cleaned.append(item)
    return cleaned


def load_recent_alerts(
    *,
    offline: bool = False,
    cache_dir: Path | None = None,
    url: str | None = None,
    ttl_seconds: float = ALERTS_TTL_SECONDS,
    timeout: float = ALERTS_TIMEOUT_SECONDS,
    fetcher: AlertsFetcher | None = None,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Return recent real-time Sentinel alerts using a 5-minute ETag-conditional cache."""
    if os.environ.get("CA9_DISABLE_REALTIME_ALERTS") == "1":
        return []

    root = _default_alerts_dir(cache_dir)
    data_path = root / ALERTS_CACHE_FILE
    meta_path = root / ALERTS_META_FILE
    now = time.time() if now_ts is None else now_ts

    cached_alerts: list[dict[str, Any]] = []
    if data_path.is_file():
        try:
            parsed = _parse_alerts_doc(data_path.read_bytes())
            if parsed is not None:
                cached_alerts = parsed
        except OSError:
            pass

    meta: dict[str, Any] = {}
    if meta_path.is_file():
        try:
            loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded_meta, dict):
                meta = loaded_meta
        except (OSError, json.JSONDecodeError):
            meta = {}

    fetched_at = meta.get("fetched_at")
    etag = meta.get("etag") if isinstance(meta.get("etag"), str) else None
    is_fresh = isinstance(fetched_at, (int, float)) and (now - float(fetched_at)) < ttl_seconds

    if offline or is_fresh:
        return cached_alerts

    target_url = url or os.environ.get("CA9_ALERTS_URL") or DEFAULT_ALERTS_URL
    fetch_fn = fetcher or _default_fetcher
    try:
        status, new_etag, body = fetch_fn(target_url, etag, timeout)
    except Exception:
        return cached_alerts

    if status == 304:
        _atomic_write_text(
            meta_path,
            json.dumps({"etag": new_etag or etag, "fetched_at": now, "url": target_url}),
        )
        return cached_alerts

    if status == 200 and body:
        parsed = _parse_alerts_doc(body)
        if parsed is not None:
            _atomic_write_text(data_path, body.decode("utf-8", errors="replace"))
            _atomic_write_text(
                meta_path,
                json.dumps({"etag": new_etag, "fetched_at": now, "url": target_url}),
            )
            return parsed

    return cached_alerts


def match_recent_alerts(
    packages: Iterable[Mapping[str, Any]],
    alerts: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Match requested packages (pinned or unpinned) against ``ca9.alerts.v1`` entries."""
    by_pkg: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for entry in alerts:
        eco = str(entry.get("ecosystem") or "").lower()
        name = str(entry.get("name") or "").strip()
        if eco not in {"npm", "pypi"} or not name:
            continue
        by_pkg.setdefault((eco, _normalize_name(eco, name)), []).append(entry)

    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for pkg in packages:
        eco = str(pkg.get("ecosystem") or "").lower()
        name = str(pkg.get("name") or "").strip()
        req_ver = pkg.get("version")
        if eco not in {"npm", "pypi"} or not name:
            continue
        norm = _normalize_name(eco, name)
        candidates = by_pkg.get((eco, norm))
        if not candidates:
            continue
        for entry in candidates:
            entry_ver = str(entry.get("version") or "").strip()
            if not entry_ver:
                continue
            if req_ver:
                if not same_version(eco, str(req_ver), entry_ver):
                    continue
                matched_ver = str(req_ver)
                unpinned = False
            else:
                matched_ver = entry_ver
                unpinned = True
            key = (eco, norm, entry_ver)
            if key in seen:
                continue
            seen.add(key)
            matches.append(
                {
                    "ecosystem": eco,
                    "name": name,
                    "version": matched_ver,
                    "alert_version": entry_ver,
                    "unpinned": unpinned,
                    "verdict": str(entry.get("verdict") or "warn"),
                    "kinds": list(entry.get("kinds") or ()),
                    "evidence": list(entry.get("evidence") or ()),
                    "reviewed_at": entry.get("reviewed_at"),
                    "sandbox_confirmed": bool(entry.get("sandbox_confirmed", False)),
                }
            )
    return matches
