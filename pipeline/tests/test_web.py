import json
import os
import threading
import urllib.error
from datetime import timedelta
from http.client import HTTPConnection

import pytest

from pipeline.collectors.nvd import CPE_URL, InvalidApiKey, NvdClient
from pipeline.common import load_env, now_kst, save_env, write_json
from pipeline.tests.test_cve import CFG, raw_cve
from pipeline.web import server, sync, webhook
from pipeline.web.server import STATIC, Api, ApiError, custom_rule, group_cpes, make_server
from pipeline.web.store import Store

TODAY = now_kst().strftime("%Y-%m-%d")
NGINX = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"


class FakeClient:
    """search 를 부를 때마다 준비한 결과를 돌려준다."""
    api_key = ""

    def __init__(self):
        self.raw, self.calls = [], []

    def search(self, start, end, *, date_field="pub", **params):
        self.calls.append(date_field)
        return self.raw

    def set_api_key(self, key):
        self.api_key = key

    def check_api_key(self, key):
        if key.startswith("bad"):
            raise InvalidApiKey()
        if key.startswith("down"):
            raise OSError("timeout")

    def search_cpes(self, keyword):
        return [("owasp", "modsecurity")] * 3 + [("x", "unrelated")]


def nginx_cve(cve_id, **kw):
    kw.setdefault("published", f"{TODAY}T00:00:00.000")
    return raw_cve(cve_id, cpes=[{"criteria": NGINX, "versionStartIncluding": "1.30.0", "versionEndExcluding": "1.30.6"}], **kw)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "web.db")


@pytest.fixture
def run(store, monkeypatch):
    """관심 모듈 하나를 확인한다. epss, kev 는 확인할 때 외부에서 받은 것처럼 넣는 값."""
    client = FakeClient()
    monkeypatch.setattr(sync, "POC_RECHECK", timedelta(0))

    def _run(raw, *, epss=None, kev=None, pocs=lambda cs: {}):
        client.raw = raw

        def epss_fn(ids):
            if isinstance(epss, Exception):
                raise epss
            return {i: {"epss": v, "percentile": 0.9} for i, v in (epss or {}).items() if i in ids}
        for w in store.watches():
            sync.sync_watch(store, client, w, CFG, kev or {}, epss_fn=epss_fn, poc_fn=pocs)
        return [(a["cve_id"], a["kind"], a["tier"]) for a in reversed(store.alerts())]
    _run.client = client
    return _run


def add(store, version="", min_tier="B"):
    return store.add_watch("nginx", version, min_tier, None, sync.baseline_start())


# ---------------------------------------------------------------- 알림 판단

def test_first_sync_is_silent_then_only_new_cves_alert(store, run):
    add(store)
    assert run([nginx_cve("CVE-2026-0001", score=9.8)]) == []
    both = [nginx_cve("CVE-2026-0001", score=9.8), nginx_cve("CVE-2026-0002", score=8.0)]
    assert run(both) == [("CVE-2026-0002", "new", "B")]
    assert run(both) == [("CVE-2026-0002", "new", "B")]   # 다시 확인해도 또 알리지 않는다
    assert run.client.calls == ["pub", "lastMod", "lastMod"]


def test_unscored_cve_alerts_once_score_arrives(store, run):
    add(store)
    run([])
    assert run([nginx_cve("CVE-2026-0003")]) == []
    assert run([nginx_cve("CVE-2026-0003", score=7.5)]) == [("CVE-2026-0003", "escalated", "B")]


def test_escalates_from_epss_and_kev_without_nvd_change(store, run):
    add(store)
    run([nginx_cve("CVE-2026-0004", score=7.5)])
    assert run([], epss={"CVE-2026-0004": 0.5}) == [("CVE-2026-0004", "escalated", "A")]
    kev = {"CVE-2026-0004": {"date_added": TODAY, "ransomware": False}}
    assert run([], kev=kev)[1:] == [("CVE-2026-0004", "kev", "S")]
    # KEV·EPSS 를 못 받아도 등급이 유지되고 알림이 반복되지 않는다
    assert len(run([], epss=OSError("down"))) == 2
    assert store.cves()[0]["tier"] == "S"


def test_old_cve_edit_is_silent_unless_newly_exploited(store, run):
    add(store)
    run([])
    old = nginx_cve("CVE-2019-0001", score=9.8, published="2019-01-01T00:00:00.000")
    assert run([old]) == []
    exploited = nginx_cve("CVE-2019-0002", score=9.8, published="2019-01-01T00:00:00.000", kev=TODAY)
    assert run([exploited]) == [("CVE-2019-0002", "kev", "S")]


def test_version_filter_hides_and_rebaselines(store, run):
    wid = add(store, version="1.28.0")
    run([])
    assert run([nginx_cve("CVE-2026-0005", score=8.0)]) == []
    assert store.cves(visible_only=True) == []
    sync.update_watch(store, wid, "1.30.5", "B")
    assert len(store.cves(visible_only=True)) == 1
    assert run([]) == []                                   # 버전을 바꿨다고 기존 CVE 가 쏟아지지 않는다
    assert run([nginx_cve("CVE-2026-0006", score=8.0)]) == [("CVE-2026-0006", "new", "B")]


def test_rejected_cve_is_removed(store, run):
    add(store)
    run([nginx_cve("CVE-2026-0007", score=8.0)])
    run([nginx_cve("CVE-2026-0007", status="Rejected")])
    assert store.cves() == []


def pocs(**known):
    """n0020=[링크] 처럼 적은 CVE 만 PoC 조회에 성공한 것으로 돌려준다."""
    return lambda cs: {c["id"]: known["n" + c["id"][-4:]] for c in cs if "n" + c["id"][-4:] in known}


def test_first_poc_alerts_once_without_tier_change(store, run):
    add(store)
    run([nginx_cve("CVE-2026-0020", score=7.5), nginx_cve("CVE-2026-0021", score=5.0)], pocs=pocs(n0020=[], n0021=[]))
    found = pocs(n0020=["https://github.com/x/poc"], n0021=["https://github.com/x/poc"])
    assert run([], pocs=pocs()) == []                                  # GitHub 조회 실패는 '없음'이 아니다
    # NVD 가 바뀌지 않아도 찾아낸다. C 등급은 알림 기준(B) 미만이라 알리지 않는다
    assert run([], pocs=found) == [("CVE-2026-0020", "poc", "B")]
    assert run([], pocs=found) == [("CVE-2026-0020", "poc", "B")]
    assert run([nginx_cve("CVE-2026-0020", score=7.5)], pocs=pocs(n0020=[])) == [("CVE-2026-0020", "poc", "B")]
    assert run([], pocs=found) == [("CVE-2026-0020", "poc", "B")]      # 사라졌다 다시 보여도 처음이 아니다
    assert store.alerts()[0]["pocs"] == ["https://github.com/x/poc"]


def test_poc_found_on_first_lookup_is_not_called_new(store, run):
    add(store)
    run([nginx_cve("CVE-2026-0022", score=7.5)], pocs=pocs())
    assert run([], pocs=pocs(n0022=["https://github.com/x/old"])) == []
    assert store.cves()[0]["data"]["pocs"] == ["https://github.com/x/old"]


def test_poc_lookup_rotates_through_large_modules(store, run, monkeypatch):
    monkeypatch.setattr(sync, "POC_LIMIT", 1)
    add(store)
    seen = []

    def lookup(cs):
        seen.extend(c["id"][-1] for c in cs)
        return {c["id"]: [] for c in cs}
    run([nginx_cve(f"CVE-2026-003{i}", score=8.0) for i in range(3)], pocs=lookup)
    run([], pocs=lookup)
    assert sorted(seen) == ["0", "1", "2"]


def test_poc_is_not_looked_up_again_within_six_hours(store, run, monkeypatch):
    monkeypatch.setattr(sync, "POC_RECHECK", timedelta(hours=5, minutes=30))
    add(store)
    looked = []

    def lookup(cs):
        looked.append(sorted(c["id"][-4:] for c in cs))
        return {c["id"]: [] for c in cs if c["id"][-4:] != "0051"}
    # 치명적 등급(먼저 조회)과 NVD 에서 수정된 CVE 에도 똑같이 적용한다. 조회에 실패한 0051 은 다음에 다시 본다
    raw = [nginx_cve("CVE-2026-0050", score=9.8), nginx_cve("CVE-2026-0051", score=8.0), nginx_cve("CVE-2026-0052", score=8.0)]
    run(raw, pocs=lookup)
    assert looked == [["0050"], ["0051", "0052"]]
    looked.clear()
    run(raw, pocs=lookup)
    assert looked == [["0051"]]
    later = now_kst() + timedelta(hours=6)
    monkeypatch.setattr(sync, "now_kst", lambda: later)
    looked.clear()
    run([], pocs=lookup)
    assert {i for ids in looked for i in ids} == {"0050", "0051", "0052"}


def test_restart_waits_for_interval_but_resumes_unfinished(store):
    wid = add(store)
    fresh = sync.Worker(store, FakeClient())
    assert fresh._all and fresh.interval_min() == 120
    store.save_news([article(1, "기사")], 90)
    store.set_setting("interval_min", "30")                 # 예전 버전에서 정한 값
    store.set_setting("last_finished", (now_kst() - timedelta(minutes=30)).isoformat(timespec="seconds"))
    again = sync.Worker(store, FakeClient())
    assert again.interval_min() == 120 and not again._all and again._requested == {wid}
    assert 80 * 60 < again.next_in_sec() <= 90 * 60 + 1
    for hours in (-3, 3, 24 * 400):                         # 시계가 되돌아간 경우, 주기가 지난 경우, 오래 꺼 둔 경우
        store.set_setting("last_finished", (now_kst() - timedelta(hours=hours)).isoformat(timespec="seconds"))
        assert sync.Worker(store, FakeClient())._all


def test_disabled_events_stay_silent_and_do_not_flood_later(store, run):
    add(store)
    run([nginx_cve("CVE-2026-0040", score=7.5)])
    store.set_setting("alert_events", "kev")
    assert run([nginx_cve("CVE-2026-0041", score=8.0)], epss={"CVE-2026-0040": 0.5}) == []
    store.set_setting("alert_events", "new,escalated,kev,poc")
    assert run([], epss={"CVE-2026-0040": 0.5}) == []
    # 실제 악용 알림만 꺼도, 등급이 오른 것이므로 등급 상승으로 알린다
    store.set_setting("alert_events", "escalated")
    assert run([], kev={"CVE-2026-0041": {"date_added": TODAY, "ransomware": False}}) == [("CVE-2026-0041", "escalated", "S")]
    store.set_setting("alert_events", "")
    assert store.alert_events() == set()


# ---------------------------------------------------------------- 웹훅

def test_delivery_retries_failures_without_resending(store, run):
    ok = store.add_webhook("ok", "json", "https://ok.example/x")
    store.add_webhook("bad", "slack", "https://bad.example/x")
    add(store)
    run([])
    run([nginx_cve("CVE-2026-0008", score=8.0)])
    sent = []

    def post(url, payload):
        if "bad" in url:
            raise urllib.error.HTTPError(url, 500, "x", None, None)
        sent.append(payload)
    assert webhook.deliver_pending(store, post) == 1
    assert webhook.deliver_pending(store, post) == 0
    assert len(sent) == 1 and sent[0]["alerts"][0]["cve_id"] == "CVE-2026-0008"
    states = {d["webhook"]: d for d in store.alerts()[0]["deliveries"]}
    assert states["ok"]["status"] == "sent" and states["bad"] == {"webhook": "bad", "status": "pending", "error": "HTTP 500"}
    assert store.pending(ok) == []


def test_payloads_escape_untrusted_text():
    alert = {**webhook.TEST_ALERTS[0], "test": False, "description": "<!channel> & @everyone " + "x" * 5000,
             "kind": "poc", "pocs": ["https://github.com/" + "x" * 500] * 3}
    slack = webhook.build_payload("slack", [alert] * webhook.BATCH)
    text = slack["blocks"][0]["text"]["text"]
    assert "&lt;!channel&gt; &amp;" in text and len(text) <= 3000
    discord = webhook.build_payload("discord", [alert] * webhook.BATCH)
    assert discord["allowed_mentions"] == {"parse": []}
    assert len(json.dumps(discord["embeds"], ensure_ascii=False)) < 6000
    assert webhook.detect_kind("https://hooks.slack.com/services/a") == "slack"
    assert webhook.detect_kind("https://discord.com/api/webhooks/1/a") == "discord"
    assert webhook.detect_kind("https://discord.com.evil.example/a") == "json"


def test_test_message_shows_every_kind_and_is_marked(store, call, monkeypatch):
    sent = []
    monkeypatch.setattr(webhook, "http_post_json", lambda url, payload: sent.append(payload))
    for kind in webhook.KINDS:
        hook = store.add_webhook(kind, kind, "https://hook.example/x")
        assert call("POST", f"/api/webhooks/{hook}/test")[0] == 200
    slack, discord, plain = sent                            # 종류마다 메시지 하나로 묶인다
    assert {a["kind"] for a in plain["alerts"]} == set(webhook.KIND_LABEL) and all(a["test"] for a in plain["alerts"])
    assert "테스트" in slack["blocks"][0]["text"]["text"] and "테스트" in discord["content"]
    titles = [b["text"]["text"] for b in slack["blocks"][1:]], [e["title"] for e in discord["embeds"]]
    for texts in titles:
        assert len(texts) == 4 and all("테스트" in t for t in texts)
        assert all(any(label in t for t in texts) for label in webhook.KIND_LABEL.values())
    assert store.alerts() == []                             # 알림 기록에는 남기지 않는다


# ---------------------------------------------------------------- 뉴스

def article(n, title, *, days=0, region="국내", summary="", published=True):
    at = (now_kst() - timedelta(days=days)).isoformat(timespec="seconds")
    return {"id": f"id{n}", "title": title, "url": f"https://news.example/{n}", "source": f"매체{n}", "region": region,
            "lang": "ko", "kind": "news", "published": at if published else None, "summary": summary, "cve_ids": []}


def test_news_accumulates_without_duplicates_and_expires(store):
    store.save_news([article(1, "오늘 기사"), article(2, "묵은 기사", days=89), article(3, "너무 오래된 기사", days=120),
                     article(4, "미래로 적힌 기사", days=-5), article(5, "시각 없는 기사", published=False)], 90)
    assert {a["id"] for a in store.news()} == {"id1", "id2", "id4", "id5"}
    assert {a["id"] for a in store.news(day=TODAY)} == {"id1", "id4", "id5"}
    store.save_news([article(1, "고친 제목")], 90)                 # RSS 에서 빠진 기사도 남고, 같은 기사는 하나로 둔다
    assert len(store.news()) == 4 and store.news(text="고친")[0]["id"] == "id1"
    store.save_news([], 30)
    assert "id2" not in {a["id"] for a in store.news()}


def test_http_news_by_day_period_and_search(store, call, tmp_path, monkeypatch):
    monkeypatch.setattr(server, "NEWS_DIR", tmp_path / "news")
    assert call("GET", "/api/news")[1]["ready"] is False
    past = (now_kst() - timedelta(days=10)).strftime("%Y-%m-%d")
    store.save_news([article(1, "가나다 회사 랜섬웨어 피해"), article(2, "가나다 회사 랜섬웨어 피해 확산"),
                     article(3, "Nginx 취약점 100% 정리", days=10, region="해외")], 90)
    latest = call("GET", "/api/news")[1]
    assert [i["coverage"] for i in latest["items"]] == [2] and latest["dates"] == [TODAY, past]
    assert [i["id"] for i in call("GET", f"/api/news?date={past}")[1]["items"]] == ["id3"]
    for query, n in (("q=NGINX", 1), ("q=100%25", 1), ("q=%25", 1), ("q=_", 0), ("", 3)):   # 전체 기간은 묶지 않는다
        assert len(call("GET", f"/api/news?date=all&{query}")[1]["items"]) == n
    assert len(call("GET", "/api/news?date=all&region=%ED%95%B4%EC%99%B8")[1]["items"]) == 1
    assert call("GET", "/api/news?date=2020-01-01")[0] == 404

    # /secnews 로 만든 날: 정리본을 함께 주고, 웹이 받은 기사보다 많으면 그쪽을 보여준다
    write_json(tmp_path / "news" / f"{past}.json", {"items": [{**article(n, f"기사 {n}"), "also": [], "coverage": 1} for n in range(7, 10)]})
    (tmp_path / "news" / f"{past}-digest.md").write_text("# 정리", encoding="utf-8")
    day = call("GET", f"/api/news?date={past}")[1]
    assert day["digest"] == "# 정리" and [i["id"] for i in day["items"]] == ["id7", "id8", "id9"]


def test_worker_saves_news_and_reports_failed_sources(store, monkeypatch):
    results = [([article(1, "기사")], [{"name": "가", "count": 1, "error": None}, {"name": "나", "count": 0, "error": "x"}]),
               ([], [{"name": "가", "count": 0, "error": "x"}])]
    monkeypatch.setattr(sync, "fetch_all", lambda sources: results.pop(0))
    worker = sync.Worker(store, FakeClient())
    worker._news()
    assert len(store.news()) == 1 and json.loads(store.get_setting("news_failed")) == ["나"] and not worker.status["news_error"]
    worker._news()
    assert worker.status["news_error"] and len(store.news()) == 1   # 못 받아도 쌓인 것은 남는다


# ---------------------------------------------------------------- 제품 찾기

def test_group_cpes_and_custom_rule():
    out = group_cpes("modsecurity", [("owasp", "modsecurity")] * 3 + [("owasp", "modsecurity_crs")] * 5 + [("x", "nginx")])
    assert [(c["cpe"], c["exact"]) for c in out] == [("owasp:modsecurity", True), ("owasp:modsecurity_crs", False)]
    assert custom_rule("tomcat", []) is None
    assert custom_rule("tomcat", ["apache:tomcat_native"])["products"] == ["tomcat", "tomcat native"]


def test_client_caches_cpe_but_not_lastmod(tmp_path):
    calls = []

    def fetch(url, **kw):
        calls.append(url)
        return {"products": [{"cpe": {"cpeName": "cpe:2.3:a:owasp:modsecurity:3.0:*"}}], "vulnerabilities": []}
    client = NvdClient(api_key="k", fetch=fetch, sleep=lambda s: None, cache_dir=tmp_path)
    assert client.search_cpes("modsecurity") == client.search_cpes("modsecurity") == [("owasp", "modsecurity")]
    assert calls == [CPE_URL]
    for _ in range(2):
        client.search(now_kst(), now_kst(), date_field="lastMod")
    assert len(calls) == 3


# ---------------------------------------------------------------- HTTP

class FakeWorker:
    status = {"running": False}

    def __init__(self):
        self.requested = []

    def request(self, watch_id=None):
        self.requested.append(watch_id)

    def next_in_sec(self):
        return 0

    def interval_min(self):
        return 60


@pytest.fixture
def call(store, tmp_path):
    server = make_server(Api(store, FakeWorker(), FakeClient(), env_path=tmp_path / ".env"), 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def _call(method, path, body=None, **headers):
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        headers = {"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}}
        conn.request(method, path, json.dumps(body or {}) if method != "GET" else None, headers)
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, json.loads(data) if res.getheader("Content-Type").startswith("application/json") else data
    yield _call
    server.shutdown()
    server.server_close()


def test_http_watch_lifecycle(store, call):
    assert all(call("GET", path)[0] == 200 for path in STATIC)
    status, created = call("POST", "/api/watches", {"name": "Tomcat", "cpes": ["apache:tomcat"], "min_tier": "A"})
    assert status == 200
    assert call("POST", "/api/watches", {"name": "tomcat"})[0] == 409
    watch = call("GET", "/api/state")[1]["watches"][0]
    assert (watch["name"], watch["quality"], watch["min_tier"]) == ("tomcat", "exact", "A")
    path = f"/api/watches/{created['id']}"
    assert call("PATCH", path, {"version": "10.1.2"})[0] == 200
    assert store.watches()[0]["version"] == "10.1.2" and store.watches()[0]["min_tier"] == "A"
    assert call("PATCH", path, {"version": "abc"})[0] == 400
    assert call("DELETE", path)[0] == 200
    assert call("DELETE", path)[0] == 404


def test_http_cves_merge_modules_and_filter(store, run, call):
    add(store)
    add(store, version="1.30.5")
    run([nginx_cve("CVE-2026-0009", score=9.8), nginx_cve("CVE-2026-0010", score=5.0)])
    data = call("GET", "/api/cves")[1]
    assert data["total"] == 2 and data["counts"] == {"B": 1, "C": 1}
    assert len(data["items"][0]["modules"]) == 2
    only_c = call("GET", "/api/cves?tier=C")[1]
    assert [i["id"] for i in only_c["items"]] == ["CVE-2026-0010"] and only_c["counts"] == {"B": 1, "C": 1}
    assert call("GET", "/api/cves?q=0009")[1]["total"] == 1


def test_http_rejects_other_sites_and_hides_webhook_url(call):
    assert call("GET", "/api/state", Host="evil.example")[0] == 403
    assert call("POST", "/api/sync", Origin="https://evil.example")[0] == 403
    assert call("POST", "/api/sync", Content_Type="text/plain")[0] == 415
    assert call("POST", "/api/webhooks", {"url": "file:///etc/passwd"})[0] == 400
    assert call("POST", "/api/webhooks", {"url": "https://hooks.slack.com/services/SECRETPART/abcd"})[0] == 200
    listed = call("GET", "/api/webhooks")[1]
    assert "SECRETPART" not in json.dumps(listed) and listed["items"][0]["kind"] == "slack"
    assert call("GET", "/api/news?date=../../x")[0] == 404
    assert call("GET", "/../store.py")[0] == 404


def test_http_nvd_key_is_checked_saved_and_masked(call, tmp_path):
    env, good = tmp_path / ".env", "0123abcd-0000-4000-8000-00000000wxyz"
    env.write_text("OTHER=1\nNVD_API_KEY=\n# 메모\n", encoding="utf-8-sig")
    before = env.read_bytes()
    assert call("PUT", "/api/nvd-key", {"key": "x" * 30 + "\nEVIL=1"})[0] == 400   # .env 에 다른 줄을 끼워 넣지 못한다
    assert call("PUT", "/api/nvd-key", {"key": "bad" + good})[0] == 400
    assert call("PUT", "/api/nvd-key", {"key": "down" + good})[0] == 502
    assert env.read_bytes() == before                                             # 확인되지 않은 키는 저장하지 않는다

    assert call("PUT", "/api/nvd-key", {"key": f" {good} "})[0] == 200
    assert env.read_text(encoding="utf-8").splitlines() == ["OTHER=1", f"NVD_API_KEY={good}", "# 메모"]
    state = call("GET", "/api/state")[1]
    assert state["nvd_key"] == {"hint": "wxyz", "locked": False} and good not in json.dumps(state)

    assert call("DELETE", "/api/nvd-key")[0] == 200
    assert call("GET", "/api/state")[1]["nvd_key"]["hint"] == "" and good not in env.read_text(encoding="utf-8")


def test_http_alert_settings(store, call):
    assert call("GET", "/api/state")[1]["events"] == ["escalated", "kev", "new", "poc"]
    assert call("PUT", "/api/settings", {"events": ["poc", "kev"]})[0] == 200
    state = call("GET", "/api/state")[1]
    assert state["events"] == ["kev", "poc"] and state["interval_min"] == 60
    assert call("PUT", "/api/settings", {"events": []})[0] == 200 and store.alert_events() == set()
    for bad in ({"events": ["x"]}, {"events": "new"}, {"events": [{}]}, {"interval_min": 60}, {}):
        assert call("PUT", "/api/settings", bad)[0] == 400


def test_changing_key_retries_failed_modules(store, tmp_path):
    worker = FakeWorker()
    api, wid = Api(store, worker, FakeClient(), env_path=tmp_path / ".env"), add(store)
    api.delete_nvd_key({}, {})
    assert worker.requested == []
    store.set_watch_error(wid, "키 오류")
    api.delete_nvd_key({}, {})
    assert worker.requested == [None]


def test_nvd_key_from_environment_is_locked(store, tmp_path):
    api = Api(store, FakeWorker(), FakeClient(), env_path=tmp_path / ".env", key_locked=True)
    with pytest.raises(ApiError) as e:
        api.delete_nvd_key({}, {})
    assert e.value.status == 409 and not (tmp_path / ".env").exists()


def test_env_file_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("SEC_TREND_TEST", "x")
    monkeypatch.delenv("SEC_TREND_TEST")
    save_env("SEC_TREND_TEST", "값", tmp_path / ".env")
    if os.name == "posix":
        assert (tmp_path / ".env").stat().st_mode & 0o077 == 0
    load_env(tmp_path / ".env")
    assert os.environ["SEC_TREND_TEST"] == "값"


def test_client_reports_invalid_key_and_applies_new_one():
    seen = []

    def fetch(url, headers=None, **kw):
        seen.append(headers)
        if headers == {"apiKey": "bad"}:
            raise urllib.error.HTTPError(url, 404, "Not Found", {"message": "Invalid apiKey."}, None)
        if headers == {"apiKey": "other"}:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return {"vulnerabilities": []}
    client = NvdClient(api_key="bad", fetch=fetch, sleep=lambda s: None, cache_dir=None)
    with pytest.raises(InvalidApiKey):
        client.search(now_kst(), now_kst())
    with pytest.raises(urllib.error.HTTPError):     # 키와 상관없는 404 를 키 문제로 보지 않는다
        client.check_api_key("other")
    client.check_api_key("good")
    client.set_api_key("good")
    client.search(now_kst(), now_kst())
    assert seen[-1] == {"apiKey": "good"} and client.delay < 1


def test_known_poc_survives_later_syncs(store):
    """PoC 는 바뀐 CVE 만 다시 조회한다. 나머지는 지난 값을 지켜야 화면 표시와 A 등급이 유지된다."""
    add(store)
    client = FakeClient()
    client.raw = [nginx_cve("CVE-2026-0011", score=9.8), nginx_cve("CVE-2026-0012", score=8.0)]

    def check(pocs):
        sync.sync_watch(store, client, store.watches()[0], CFG, {}, epss_fn=lambda ids: {},
                        poc_fn=lambda cs: {c["id"]: list(pocs) for c in cs})
        return {r["cve_id"]: (r["tier"], r["data"]["pocs"]) for r in store.cves()}
    expected = {"CVE-2026-0011": ("A", ["https://poc"]), "CVE-2026-0012": ("B", ["https://poc"])}
    assert check(["https://poc"]) == expected
    client.raw = []
    assert check([]) == expected          # GitHub 조회가 실패한 경우


def test_store_folder_is_private(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX 권한")
    Store(tmp_path / "web" / "x.db")
    assert (tmp_path / "web").stat().st_mode & 0o077 == 0
