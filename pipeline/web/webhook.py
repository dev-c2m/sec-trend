"""웹훅 메시지 만들기와 보내기. Slack, Discord, 일반 JSON 을 지원한다."""
import urllib.error
from urllib.parse import urlsplit

from pipeline.common import http_post_json

KINDS = ("slack", "discord", "json")
BATCH = 5            # 메시지 하나에 담는 CVE 수
MAX_ATTEMPTS = 48    # 확인할 때마다 한 번씩 다시 시도한다 (2시간 주기면 나흘)
KIND_LABEL = {"new": "새 CVE", "escalated": "등급 상승", "kev": "실제 악용 확인", "poc": "PoC 첫 공개"}
COLORS = {"S": 0xB3261E, "A": 0xC2570C, "B": 0x9A7400, "C": 0x64748B}


def detect_kind(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if host == "hooks.slack.com":
        return "slack"
    if host in ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"):
        return "discord"
    return "json"


def mask_url(url: str) -> str:
    """웹훅 주소는 그 자체가 비밀번호라 화면에는 호스트와 끝 4글자만 보여준다."""
    host = urlsplit(url).hostname or ""
    return f"{host}/…{url[-4:]}"


def _title(a: dict) -> str:
    change = f" {a['prev_tier']}→{a['tier']}" if a.get("prev_tier") else ""
    test = "테스트 " if a.get("test") else ""
    return f"{test}[{a['tier']}] {a['module']} · {a['cve_id']} ({KIND_LABEL[a['kind']]}{change})"


def _facts(a: dict) -> str:
    parts = list(a["reasons"])
    if a.get("cvss") is not None and not any("CVSS" in r for r in parts):
        parts.append(f"CVSS {a['cvss']}")
    if a.get("epss") is not None and not any("EPSS" in r for r in parts):
        parts.append(f"EPSS {a['epss']:.1%}")
    if a.get("version"):
        parts.append(f"{a['version']} " + ("해당" if a["version_affected"] else "해당 여부 확인 필요"))
    return " · ".join(parts)


def _poc(a: dict) -> str:
    pocs = a.get("pocs") or []
    more = f" 외 {len(pocs) - 1}개" if len(pocs) > 1 else ""
    return f"{_cut(pocs[0], 200)}{more} (가짜나 악성코드일 수 있으니 주의)" if pocs else ""


def _cut(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n - 1].rstrip() + "…"


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_payload(kind: str, alerts: list[dict]) -> dict:
    is_test = any(a.get("test") for a in alerts)
    summary = (TEST_NOTICE if is_test else f"sec-trend: {_title(alerts[0])}" if len(alerts) == 1
               else f"sec-trend: 관심 모듈 CVE {len(alerts)}건")
    if kind == "slack":
        blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(filter(None, (
            f"*<{a['url']}|{_slack_escape(_title(a))}>*",
            _slack_escape(_facts(a)),
            _slack_escape("영향 버전: " + _cut(", ".join(a["affected"]), 300)) if a["affected"] else "",
            _slack_escape("공개 PoC: " + _poc(a)) if _poc(a) else "",
            _slack_escape(_cut(a["description"], 500)))))}} for a in alerts]
        if is_test:  # Slack 은 blocks 가 있으면 text 를 본문에 보여주지 않는다
            blocks.insert(0, {"type": "section", "text": {"type": "mrkdwn", "text": f"*{TEST_NOTICE}*"}})
        return {"text": _slack_escape(summary), "blocks": blocks}
    if kind == "discord":
        embeds = []
        for a in alerts:
            fields = [{"name": "근거", "value": _cut(_facts(a), 1000)}]
            if a["affected"]:
                fields.append({"name": "영향 버전", "value": _cut("\n".join(a["affected"]), 300)})
            if _poc(a):
                fields.append({"name": "공개 PoC", "value": _poc(a)})
            embeds.append({"title": _cut(_title(a), 250), "url": a["url"], "color": COLORS[a["tier"]],
                           "description": _cut(a["description"], 500), "fields": fields})
        # 설명에 @everyone 같은 문자열이 있어도 멘션되지 않게 한다.
        return {"content": _cut(summary, 1900), "embeds": embeds, "allowed_mentions": {"parse": []}}
    return {"event": "cve.alert", "text": summary,
            "alerts": [{k: v for k, v in a.items() if k != "alert_id"} for a in alerts]}


def _sample(n: int, kind: str, tier: str, reasons: list[str], when: str, **extra) -> dict:
    return {"test": True, "module": "nginx", "version": "1.30.5", "version_affected": True, "cve_id": f"CVE-0000-000{n}",
            "kind": kind, "tier": tier, "prev_tier": None, "reasons": reasons, "cvss": 8.1, "epss": 0.012,
            "affected": ["예시 nginx: 1.30.0 ≤ v < 1.30.6"], "pocs": [], "published": "2026-01-01", "url": "https://nvd.nist.gov/",
            "description": f"{when} 이렇게 알립니다. 여기에는 CVE 설명이 들어갑니다.", **extra}


# '테스트 보내기'가 보내는 예시. 상황마다 하나씩, 한 메시지에 담긴다.
TEST_ALERTS = [
    _sample(1, "new", "B", ["CVSS 8.1"], "관심 모듈에 새 CVE 가 나오면"),
    _sample(2, "escalated", "A", ["EPSS 23.0%"], "등급이 오르면", prev_tier="B", epss=0.23),
    _sample(3, "kev", "S", ["CISA KEV 등재"], "실제 공격에 쓰였다고 확인되면", prev_tier="A", epss=0.62),
    _sample(4, "poc", "B", ["CVSS 8.1"], "공격 코드가 처음 공개되면", pocs=["https://example.com/poc"]),
]
TEST_NOTICE = "sec-trend 테스트 메시지입니다. 아래는 모두 예시이며 실제 취약점이 아닙니다."


def _error_text(e: Exception) -> str:
    # 예외 문구에 웹훅 주소가 섞이지 않게 필요한 정보만 고른다.
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, urllib.error.URLError):
        return "연결 실패"
    return type(e).__name__


def send(hook: dict, alerts: list[dict], post=None) -> str | None:
    """보내고 성공하면 None, 실패하면 오류 문구를 돌려준다."""
    try:
        (post or http_post_json)(hook["url"], build_payload(hook["kind"], alerts))
        return None
    except Exception as e:  # 웹훅 하나가 잘못돼도 수집과 다른 웹훅은 계속한다
        return _error_text(e)


def deliver_pending(store, post=None) -> int:
    """대기 중인 알림을 웹훅마다 묶어 보낸다. 실패한 것은 남겨 두고 다음 확인 때 다시 보낸다."""
    sent = 0
    for hook in store.webhooks():
        if not hook["enabled"]:
            continue
        waiting = store.pending(hook["id"])
        for i in range(0, len(waiting), BATCH):
            chunk = waiting[i:i + BATCH]
            error = send(hook, chunk, post)
            store.mark_delivery([a["alert_id"] for a in chunk], hook["id"], error, MAX_ATTEMPTS)
            if error:
                print(f"[web] 웹훅 '{hook['name']}' 전송 실패: {error}")
                break
            sent += len(chunk)
    return sent
