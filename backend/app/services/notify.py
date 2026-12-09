"""알림: 스캔에서 새 Critical/High finding이 생기면 Slack Incoming Webhook으로 보낸다 (SLACK_WEBHOOK_URL).

- 외부 라이브러리 없이 표준 라이브러리 urllib로 보낸다 (타임아웃 5초, 실패는 로그만 남기고 스캔에 영향 없음)
- 웹훅 URL은 비밀값이다. .env로만 받고 로그·감사 로그·예외 메시지에 넣지 않는다.
"""

from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Callable

from app.core.config import Settings
from app.models._types import SEVERITY_RANK
from app.worker.diff import ChangeSpec

log = logging.getLogger(__name__)
MAX_LINES = 15


def findings_to_notify(changes: list[ChangeSpec], min_severity: str) -> list[dict]:
    floor = SEVERITY_RANK[min_severity]
    found = [c.detail for c in changes if c.change_type == "new_finding" and SEVERITY_RANK.get(c.detail.get("severity"), -1) >= floor]
    return sorted(found, key=lambda d: (-SEVERITY_RANK[d["severity"]], d.get("ip", ""), d.get("port") or 0))


def build_message(job_id: int, target: str, findings: list[dict], base_url: str | None) -> dict:
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium")}
    summary = ", ".join(f"{s.capitalize()} {n}" for s, n in counts.items() if n)
    lines = [
        f"• *[{f['severity'].upper()}]* `{f.get('ip')}{':' + str(f['port']) if f.get('port') else ''}` {_md(f.get('title', ''))}"
        for f in findings[:MAX_LINES]
    ]
    if len(findings) > MAX_LINES:
        lines.append(f"…외 {len(findings) - MAX_LINES}건")
    link = f"\n<{base_url.rstrip('/')}/scans/{job_id}|스캔 #{job_id} 보기>" if base_url else f"\n스캔 #{job_id}"
    text = f":rotating_light: *AWS ASM* — `{target}` 에서 새 Finding {len(findings)}건 ({summary})"
    return {
        "text": text,  # 알림 미리보기용
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines) + link}},
        ],
    }


def _md(s: str) -> str:
    """Slack mrkdwn 제어문자 이스케이프 (스캔 대상이 제목을 조작해 링크·멘션을 넣지 못하게)."""
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:200]


def _post(url: str, payload: dict) -> None:
    if not url.startswith("https://hooks.slack.com/"):  # 설정 검증과 별개로 한 번 더 (file:// 등 차단)
        raise ValueError("unexpected webhook URL")
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 (https://hooks.slack.com/ 만 허용)
        resp.read()


def notify_new_findings(settings: Settings, job_id: int, target: str, changes: list[ChangeSpec],
                        post: Callable[[str, dict], None] | None = None) -> int:  # fmt: skip
    """보낸 finding 수를 돌려준다. 설정이 없거나 보낼 것이 없으면 0."""
    if settings.slack_webhook_url is None:
        return 0
    findings = findings_to_notify(changes, settings.notify_min_severity)
    if not findings:
        return 0
    try:
        (post or _post)(settings.slack_webhook_url.get_secret_value(), build_message(job_id, target, findings, settings.public_base_url))
    except Exception as e:  # 웹훅 URL이 예외 메시지에 들어가지 않도록 타입만 남긴다
        log.warning("slack notification failed for scan %s: %s", job_id, type(e).__name__)
        return 0
    return len(findings)
