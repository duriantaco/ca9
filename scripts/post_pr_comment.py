"""Post or update a single sticky ca9 PR review comment via the GitHub REST API."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

STICKY_MARKER = "<!-- ca9-pr-review -->"
MAX_COMMENT_CHARS = 64_000
MAX_COMMENT_PAGES = 10
_FENCE_RE = re.compile(r"^(`{3,})")


def _github_request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ca9-github-action",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw) if raw.strip() else None


def truncate_comment_body(body: str, *, limit: int = MAX_COMMENT_CHARS) -> str:
    """Truncate Markdown safely, closing any open code fences and ``<details>`` blocks."""
    if len(body) <= limit:
        return body
    suffix_base = "\n\n_Report truncated to fit GitHub's PR comment size limit._\n"
    # Reserve worst-case room for closing fence + closing </details> tags + suffix
    reserve = len(suffix_base) + 64
    cut = body[: max(0, limit - reserve)]
    # Cut cleanly at last newline when possible
    last_nl = cut.rfind("\n")
    if last_nl > 0:
        cut = cut[:last_nl]

    open_fence: str | None = None
    open_details = 0
    for line in cut.splitlines():
        stripped = line.lstrip()
        fence_match = _FENCE_RE.match(stripped)
        if fence_match:
            run = fence_match.group(1)
            if open_fence is None:
                open_fence = run
            elif len(run) >= len(open_fence) and stripped == run:
                open_fence = None
        if open_fence is None:
            open_details += line.lower().count("<details")
            open_details -= line.lower().count("</details>")
            open_details = max(0, open_details)

    closers: list[str] = []
    if open_fence is not None:
        closers.append(open_fence)
    for _ in range(open_details):
        closers.append("</details>")
    closer_block = ("\n" + "\n".join(closers)) if closers else ""
    result = f"{cut.rstrip()}{closer_block}{suffix_base}"
    if len(result) > limit:
        return result[:limit]
    return result


def extract_pr_number(event_path: Path) -> int | None:
    if not event_path.is_file():
        return None
    try:
        data = json.loads(event_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    pr = data.get("pull_request")
    if (
        isinstance(pr, dict)
        and isinstance(pr.get("number"), int)
        and not isinstance(pr["number"], bool)
    ):
        return int(pr["number"])
    number = data.get("number")
    if isinstance(number, int) and not isinstance(number, bool):
        return number
    return None


def _is_trusted_sticky_author(comment: dict[str, Any], expected_login: str | None) -> bool:
    user = comment.get("user")
    if not isinstance(user, dict):
        return False
    login = str(user.get("login") or "").lower()
    if expected_login and login == expected_login.lower():
        return True
    return login == "github-actions[bot]"


def _resolve_actor_login(api_url: str, token: str, request_fn) -> str | None:
    try:
        user = request_fn(f"{api_url.rstrip('/')}/user", token=token, method="GET")
    except Exception:
        return "github-actions[bot]"
    if isinstance(user, dict) and isinstance(user.get("login"), str) and user["login"]:
        return user["login"]
    return "github-actions[bot]"


def upsert_pr_comment(
    *,
    api_url: str,
    repository: str,
    pr_number: int,
    token: str,
    body: str,
    request_fn=_github_request,
    expected_login: str | None = None,
) -> dict[str, Any]:
    if STICKY_MARKER not in body:
        body = f"{STICKY_MARKER}\n{body}"
    body = truncate_comment_body(body)

    base = api_url.rstrip("/")
    actor_login = expected_login or _resolve_actor_login(base, token, request_fn)
    existing_id: int | None = None
    for page in range(1, MAX_COMMENT_PAGES + 1):
        comments_url = (
            f"{base}/repos/{repository}/issues/{pr_number}/comments?per_page=100&page={page}"
        )
        existing = request_fn(comments_url, token=token, method="GET")
        if not isinstance(existing, list) or not existing:
            break
        for item in existing:
            if (
                isinstance(item, dict)
                and isinstance(item.get("id"), int)
                and STICKY_MARKER in str(item.get("body") or "")
                and _is_trusted_sticky_author(item, actor_login)
            ):
                existing_id = int(item["id"])
                break
        if existing_id is not None or len(existing) < 100:
            break

    if existing_id is not None:
        patch_url = f"{base}/repos/{repository}/issues/comments/{existing_id}"
        res = request_fn(patch_url, token=token, method="PATCH", payload={"body": body})
        return {"action": "updated", "comment_id": existing_id, "response": res}

    post_url = f"{base}/repos/{repository}/issues/{pr_number}/comments"
    res = request_fn(post_url, token=token, method="POST", payload={"body": body})
    comment_id = res.get("id") if isinstance(res, dict) else None
    return {"action": "created", "comment_id": comment_id, "response": res}


def _append_step_summary(body: str) -> None:
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_env:
        return
    try:
        with Path(summary_env).open("a", encoding="utf-8") as handle:
            handle.write("\n" + truncate_comment_body(body) + "\n")
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("Usage: post_pr_comment.py <markdown_report_path>", file=sys.stderr)
        return 2
    report_path = Path(args[0])
    if not report_path.is_file():
        print(f"ca9 report file not found: {report_path}", file=sys.stderr)
        return 1

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", ""))
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").strip()

    pr_number = extract_pr_number(event_path)
    if not token or not repository or pr_number is None:
        print(
            "Skipping PR comment: GITHUB_TOKEN, GITHUB_REPOSITORY, or pull_request event missing.",
            file=sys.stderr,
        )
        return 0

    body = report_path.read_text(encoding="utf-8")
    try:
        result = upsert_pr_comment(
            api_url=api_url,
            repository=repository,
            pr_number=pr_number,
            token=token,
            body=body,
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print(
                "::warning::Skipping ca9 PR comment (HTTP 403 — read-only token on fork PR or "
                "missing pull-requests: write permission). Writing report to job summary instead."
            )
            _append_step_summary(body)
            return 0
        print(f"Failed to post ca9 PR comment (HTTP {exc.code}): {exc.reason}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Failed to post ca9 PR comment: {exc.reason}", file=sys.stderr)
        return 1

    print(f"ca9 PR comment {result['action']} (id={result['comment_id']}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
