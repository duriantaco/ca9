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
VALID_COMMENT_ON = ("findings", "block", "always")
MAX_COMMENT_CHARS = 64_000
MAX_COMMENT_PAGES = 10
_FENCE_RE = re.compile(r"^(`{3,})")
_DECISION_MARKER_RE = re.compile(
    r"^\s*<!--\s*ca9-decision:(pass|review|block|incomplete)\s*-->\s*$",
    re.IGNORECASE,
)
_PR_HEADING_RE = re.compile(
    r"^\s*##\s+ca9 Supply-Chain PR Review\s+[—-]\s+\*\*(PASS|REVIEW|BLOCK|INCOMPLETE)\*\*\s*$",
    re.IGNORECASE,
)
_NPM_HEADING_RE = re.compile(
    r"^\s*npm dependency review\s+[—-]\s+\*\*(pass|review|block|incomplete)\*\*",
    re.IGNORECASE,
)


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


def extract_decision(body: str, *, exit_code: str | None = None) -> str | None:
    """Extract the review decision strictly from trusted header lines (never body snippets)."""
    header_lines = [line for line in body.splitlines()[:8] if line.strip()][:5]
    for line in header_lines:
        match = _DECISION_MARKER_RE.match(line)
        if match:
            return match.group(1).lower()
    for line in header_lines:
        match = _PR_HEADING_RE.match(line) or _NPM_HEADING_RE.match(line)
        if match:
            return match.group(1).lower()
        if line.strip() == "No npm package-lock.json changes to review.":
            return "pass"
    if exit_code is not None and str(exit_code).strip() == "0":
        return "pass"
    return None


def _strip_leading_markers(body: str) -> str:
    lines = body.splitlines()
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped or stripped == STICKY_MARKER or _DECISION_MARKER_RE.match(stripped):
            idx += 1
            continue
        break
    return "\n".join(lines[idx:]).strip()


def build_resolved_comment_body(body: str) -> str:
    """Compact resolved comment body replacing an earlier finding comment once fixed."""
    inner = _strip_leading_markers(body)
    parts = [
        STICKY_MARKER,
        "<!-- ca9-decision:pass -->",
        "## ca9 Supply-Chain PR Review — **PASS** (resolved)",
        "",
        "All previously flagged supply-chain findings are resolved.",
    ]
    if inner:
        parts.extend(
            [
                "",
                "<details><summary>Latest review summary</summary>",
                "",
                inner,
                "",
                "</details>",
            ]
        )
    return "\n".join(parts) + "\n"


def _should_create_comment(comment_on: str, decision: str | None) -> bool:
    if comment_on == "always":
        return True
    if comment_on == "findings":
        return decision != "pass"
    if comment_on == "block":
        return decision == "block"
    raise ValueError(f"comment_on must be one of {VALID_COMMENT_ON}, got {comment_on!r}")


def upsert_pr_comment(
    *,
    api_url: str,
    repository: str,
    pr_number: int,
    token: str,
    body: str,
    request_fn=_github_request,
    expected_login: str | None = None,
    comment_on: str = "findings",
    decision: str | None = None,
    exit_code: str | None = None,
) -> dict[str, Any]:
    mode = comment_on.strip().lower()
    if mode not in VALID_COMMENT_ON:
        raise ValueError(f"comment_on must be one of {VALID_COMMENT_ON}, got {comment_on!r}")

    resolved_decision = (
        decision.strip().lower()
        if isinstance(decision, str) and decision.strip()
        else extract_decision(body, exit_code=exit_code)
    )
    should_create = _should_create_comment(mode, resolved_decision)

    if STICKY_MARKER not in body:
        body = f"{STICKY_MARKER}\n{body}"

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
        if resolved_decision == "pass" and mode != "always":
            final_body = truncate_comment_body(build_resolved_comment_body(body))
            action_name = "resolved"
        else:
            final_body = truncate_comment_body(body)
            action_name = "updated"
        patch_url = f"{base}/repos/{repository}/issues/comments/{existing_id}"
        res = request_fn(patch_url, token=token, method="PATCH", payload={"body": final_body})
        return {
            "action": action_name,
            "comment_id": existing_id,
            "decision": resolved_decision,
            "response": res,
        }

    if not should_create:
        return {
            "action": "skipped",
            "comment_id": None,
            "decision": resolved_decision,
            "reason": "clean_pr" if resolved_decision == "pass" else "below_comment_threshold",
            "response": None,
        }

    final_body = truncate_comment_body(body)
    post_url = f"{base}/repos/{repository}/issues/{pr_number}/comments"
    res = request_fn(post_url, token=token, method="POST", payload={"body": final_body})
    comment_id = res.get("id") if isinstance(res, dict) else None
    return {
        "action": "created",
        "comment_id": comment_id,
        "decision": resolved_decision,
        "response": res,
    }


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
    comment_on = os.environ.get("CA9_COMMENT_ON", "findings").strip().lower() or "findings"
    exit_code = os.environ.get("CA9_EXIT_CODE", "").strip() or None
    skip_summary = os.environ.get("CA9_SKIP_STEP_SUMMARY", "").strip().lower() == "true"

    positional: list[str] = []
    idx = 0
    while idx < len(args):
        if args[idx] == "--comment-on":
            if idx + 1 >= len(args):
                print("Missing value for --comment-on", file=sys.stderr)
                return 2
            comment_on = args[idx + 1].strip().lower()
            idx += 2
        elif args[idx].startswith("--comment-on="):
            comment_on = args[idx].split("=", 1)[1].strip().lower()
            idx += 1
        else:
            positional.append(args[idx])
            idx += 1

    if len(positional) != 1:
        print(
            "Usage: post_pr_comment.py [--comment-on findings|block|always] <markdown_report_path>",
            file=sys.stderr,
        )
        return 2
    if comment_on not in VALID_COMMENT_ON:
        print(
            f"Invalid comment-on value {comment_on!r}; expected one of: {', '.join(VALID_COMMENT_ON)}",
            file=sys.stderr,
        )
        return 2

    report_path = Path(positional[0])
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
            comment_on=comment_on,
            exit_code=exit_code,
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print(
                "::warning::Skipping ca9 PR comment (HTTP 403 — read-only token on fork PR or "
                "missing pull-requests: write permission). Writing report to job summary instead."
            )
            if not skip_summary:
                _append_step_summary(body)
            return 0
        print(f"Failed to post ca9 PR comment (HTTP {exc.code}): {exc.reason}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Failed to post ca9 PR comment: {exc.reason}", file=sys.stderr)
        return 1

    if result["action"] == "skipped":
        if not skip_summary:
            _append_step_summary(body)
        print(
            f"ca9 PR comment skipped (decision={result.get('decision') or 'unknown'}, "
            f"comment-on={comment_on}; PR kept quiet)."
        )
        return 0

    print(f"ca9 PR comment {result['action']} (id={result['comment_id']}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
