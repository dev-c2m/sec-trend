"""관심 모듈의 CVE 를 주기적으로 확인하고, 알릴 것을 골라 웹훅으로 보낸다.

- 등록 직후: 최근 1년 CVE 를 받아 목록만 채운다. 이미 나와 있던 CVE 라 알리지 않는다.
- 그다음부터: 지난 확인 이후 NVD 에서 새로 나오거나 수정된 CVE 만 받는다. PC 가 꺼져 있던 기간도 이때 따라잡는다.
- 확인할 때마다 KEV·EPSS 로 등급을 다시 매기고 PoC 를 찾아본다. 등급이 오르거나 PoC 가 처음 나온 CVE 도 알린다.
"""
import json
import threading
import time
from datetime import datetime, timedelta

from pipeline.collect_cve import attach_display_pocs, enrich_and_rank, to_output
from pipeline.collect_news import enabled_sources, fetch_all
from pipeline.collectors import nvd
from pipeline.collectors.epss import load_epss
from pipeline.collectors.kev import load_kev
from pipeline.collectors.poc import find_pocs
from pipeline.common import load_toml, now_kst
from pipeline.matching import match_reason, module_rule, version_affected
from pipeline.scoring import TIER_ORDER
from pipeline.web import webhook
from pipeline.web.store import Store, now_iso

BASELINE_DAYS = 365
OVERLAP = timedelta(days=1)     # NVD 반영이 늦은 것을 놓치지 않도록 겹쳐서 조회한다
POC_LIMIT = 150                 # 확인 한 번에 모듈마다 PoC 를 찾아보는 CVE 수
NEWS_KEEP_DAYS = 90
INTERVALS = (120, 180, 360, 720, 1440)      # 분. NVD 가 자동 요청을 2시간에 한 번 이하로 권장한다
POC_RECHECK = timedelta(hours=5, minutes=30)  # PoC 모음이 6시간마다 갱신된다. 실행 시각이 조금 흔들려도 건너뛰지 않게 여유를 둔다


def rule_for(watch: dict) -> dict:
    """직접 고른 제품(rule)이 있으면 그것을, 없으면 modules.toml 규칙을 쓴다."""
    if watch["rule"]:
        return {"name": watch["name"], "quality": "exact", "components": [], **json.loads(watch["rule"])}
    return module_rule(watch["name"], load_toml("modules.toml").get("modules", {}))


def baseline_start() -> str:
    return (now_kst() - timedelta(days=BASELINE_DAYS)).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- 알릴지 판단

def decide(prev: dict | None, cve: dict, watch: dict, events: set[str], poc_new: bool = False) -> tuple[str | None, str | None]:
    """(새 notified_tier, 알림 종류 또는 None). 해당 버전에 영향이 있거나 확인이 필요한 CVE 에만 쓴다.

    꺼 둔 상황도 notified_tier 는 올린다. 나중에 다시 켰을 때 지난 일이 한꺼번에 오지 않게 하기 위해서다.
    """
    tier = cve["tier"]
    done = prev["notified_tier"] if prev else None
    if watch["last_synced"] is None:
        return tier, None                          # 등록 직후 첫 수집
    improved = not done or TIER_ORDER[tier] < TIER_ORDER[done]
    if not improved and not poc_new:
        return done, None                          # 이미 이 등급 이상으로 알렸다
    kev_date = (cve.get("kev") or {}).get("date_added") or ""
    is_old = (cve.get("published") or "")[:10] < watch["baseline_from"]
    if prev is None and is_old and kev_date < watch["created_at"][:10]:
        return tier, None                          # 오래된 CVE 의 정보만 수정된 경우
    if TIER_ORDER[tier] > TIER_ORDER[watch["min_tier"]]:
        return done, None                          # 알릴 등급 미만. 나중에 등급이 오르면 그때 알린다
    kinds = []                                     # 해당하는 상황을 중요한 순으로. 켜 둔 것 중 첫 번째로 한 번만 알린다
    if improved:
        if tier == "S" and (prev or is_old):
            kinds.append("kev")
        if prev and TIER_ORDER[tier] < TIER_ORDER[prev["tier"]]:
            kinds.append("escalated")
        if not kinds:
            kinds.append("new")
    if poc_new:
        kinds.append("poc")
    return tier if improved else done, next((k for k in kinds if k in events), None)


def alert_data(watch: dict, cve: dict, rule: dict, kind: str, prev_tier: str | None) -> dict:
    out = to_output(cve, rule)
    return {
        "module": watch["name"], "version": watch["version"], "version_affected": cve["version_affected"],
        "cve_id": cve["id"], "kind": kind, "tier": cve["tier"],
        "prev_tier": prev_tier if prev_tier and prev_tier != cve["tier"] else None,
        "reasons": cve["reasons"], "cvss": (cve.get("cvss") or {}).get("score"),
        "epss": (cve.get("epss") or {}).get("epss"), "affected": out["affected"],
        "pocs": cve.get("pocs", []), "description": cve["description"], "published": out["published"], "url": cve["nvd_url"],
    }


# ---------------------------------------------------------------- 저장

def _flag(value: bool | None) -> int | None:
    return None if value is None else int(value)


def _version_check(cve: dict, watch: dict, rule: dict) -> bool | None:
    # 버전을 적지 않은 모듈은 모든 버전을 대상으로 보므로 '확인 필요'가 아니라 해당으로 둔다.
    return version_affected(cve, rule, watch["version"]) if watch["version"] else True


def apply(store: Store, watch_id: int, cves: list[dict], removed: set[str], synced_at: str) -> int:
    """수집 결과를 저장하고 알림을 만든다. 만든 알림 수를 돌려준다.

    수집하는 동안 사용자가 버전이나 알릴 등급을 바꿨을 수 있어 모듈 정보를 다시 읽는다.
    """
    created = 0
    events = store.alert_events()
    with store.tx() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM watches WHERE id = ?", (watch_id,)).fetchone()
        if row is None:
            return 0
        watch = dict(row)
        rule = rule_for(watch)
        prev = {r["cve_id"]: dict(r) for r in db.execute(
            "SELECT cve_id, tier, notified_tier, first_seen FROM cves WHERE watch_id = ?", (watch_id,))}
        hooks = [r["id"] for r in db.execute("SELECT id FROM webhooks WHERE enabled = 1")]
        for cve_id in removed:
            db.execute("DELETE FROM cves WHERE watch_id = ? AND cve_id = ?", (watch_id, cve_id))
        for c in cves:
            old, poc_new = prev.get(c["id"]), c.pop("_poc_new", False)
            c["version_affected"] = _version_check(c, watch, rule)
            notified, kind = (old["notified_tier"] if old else None), None
            if c["version_affected"] is not False:
                notified, kind = decide(old, c, watch, events, poc_new)
            db.execute("INSERT OR REPLACE INTO cves VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (watch_id, c["id"], c["tier"], (c.get("published") or "")[:10], _flag(c["version_affected"]),
                        notified, old["first_seen"] if old else synced_at, json.dumps(c, ensure_ascii=False)))
            if kind:
                data = alert_data(watch, c, rule, kind, old["tier"] if old and TIER_ORDER[c["tier"]] < TIER_ORDER[old["tier"]] else None)
                alert_id = db.execute("INSERT INTO alerts (watch_id, cve_id, created_at, data) VALUES (?, ?, ?, ?)",
                                      (watch_id, c["id"], now_iso(), json.dumps(data, ensure_ascii=False))).lastrowid
                db.executemany("INSERT INTO deliveries (alert_id, webhook_id) VALUES (?, ?)",
                               [(alert_id, h) for h in hooks])
                created += 1
        db.execute("UPDATE watches SET last_synced = ?, error = NULL WHERE id = ?", (synced_at, watch_id))
    return created


def update_watch(store: Store, watch_id: int, version: str, min_tier: str) -> None:
    """버전·알릴 등급을 바꾼다. 지금 보이는 CVE 는 이미 아는 것으로 처리해 한꺼번에 알림이 가지 않게 한다."""
    with store.tx() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE watches SET version = ?, min_tier = ? WHERE id = ?", (version, min_tier, watch_id))
        watch = dict(db.execute("SELECT * FROM watches WHERE id = ?", (watch_id,)).fetchone())
        rule = rule_for(watch)
        for r in db.execute("SELECT cve_id, tier, data FROM cves WHERE watch_id = ?", (watch_id,)).fetchall():
            cve = json.loads(r["data"])
            cve["version_affected"] = _version_check(cve, watch, rule)
            db.execute("UPDATE cves SET version_affected = ?, notified_tier = ?, data = ? "
                       "WHERE watch_id = ? AND cve_id = ?",
                       (_flag(cve["version_affected"]), None if cve["version_affected"] is False else r["tier"],
                        json.dumps(cve, ensure_ascii=False), watch_id, r["cve_id"]))


# ---------------------------------------------------------------- 수집

def _elapsed(since: str | None, now: datetime) -> timedelta:
    """since 부터 지난 시간. 기록이 없거나 PC 시계가 되돌아가 미래로 찍혀 있으면 아주 오래된 것으로 본다."""
    passed = now - datetime.fromisoformat(since) if since else timedelta.max
    return passed if passed >= timedelta(0) else timedelta.max


def sync_watch(store: Store, client, watch: dict, cfg: dict, kev_map: dict,
               *, epss_fn=None, poc_fn=None) -> int:
    epss_fn, poc_fn = epss_fn or load_epss, poc_fn or find_pocs
    rule = rule_for(watch)
    now = now_kst()
    if watch["last_synced"] is None:
        raw = client.search(now - timedelta(days=BASELINE_DAYS), now, keywordSearch=rule["keyword"])
    else:
        raw = client.search(datetime.fromisoformat(watch["last_synced"]) - OVERLAP, now, date_field="lastMod",
                            keywordSearch=rule["keyword"])

    known = {r["cve_id"]: r["data"] for r in store.cves(watch["id"])}
    known_pocs = {i: c.get("pocs", []) for i, c in known.items()}  # enrich_and_rank 가 pocs 를 비우므로 먼저 챙긴다
    poc_seen = {i: c.get("poc_checked_at") for i, c in known.items()}
    fresh, removed = {}, set()
    for r in raw:
        c = nvd.normalize(r)
        c["match"] = None if c["status"] == "Rejected" else match_reason(c, rule)
        if c["match"]:
            fresh[c["id"]] = c
        elif c["id"] in known:
            removed.add(c["id"])
    cves = [c for cid, c in {**known, **fresh}.items() if cid not in removed]

    # 외부 API 가 잠깐 실패했다고 등급이 내려가지 않도록 지난번에 얻은 값을 이어서 쓴다.
    def epss_or_known(ids):
        values = {i: known[i]["epss"] for i in ids if i in known and known[i].get("epss")}
        try:
            values.update(epss_fn(ids))
        except Exception as e:
            print(f"[web] EPSS 조회 실패, 지난 값을 씁니다: {type(e).__name__}")
        return values

    poc_checked = set()

    def poc_or_known(items):
        stale = [c for c in items if _elapsed(poc_seen.get(c["id"]), now) >= POC_RECHECK]
        found = poc_fn(stale) if stale else {}
        poc_checked.update(found)
        return {c["id"]: found.get(c["id"]) or known_pocs.get(c["id"], []) for c in items}

    kevs = {**{i: c["kev"] for i, c in known.items() if c.get("kev")}, **kev_map}
    for c in cves:
        c.pop("_poc_checked", None)
    ranked = enrich_and_rank(cves, kevs, cfg, epss_fn=epss_or_known, poc_fn=poc_or_known)
    attach_display_pocs([c for c in ranked if c["id"] in fresh][:POC_LIMIT], poc_or_known)
    # PoC 는 NVD 정보가 바뀌지 않아도 나온다. 알림 대상 등급 중 아직 PoC 가 없는 것을, 본 지 오래된 것부터 다시 본다.
    due = [c for c in ranked if not c.get("_poc_checked") and not known_pocs.get(c["id"])
           and TIER_ORDER[c["tier"]] <= TIER_ORDER[watch["min_tier"]]]
    attach_display_pocs(sorted(due, key=lambda c: poc_seen.get(c["id"]) or "")[:POC_LIMIT], poc_or_known)
    for c in ranked:
        cid = c["id"]
        if not c.pop("_poc_checked", False):
            c["pocs"] = known_pocs.get(cid, [])
        # 전에 찾아봤을 때 없던 것만 '처음 공개'다. 처음 찾아본 CVE 의 PoC 는 언제 나왔는지 알 수 없다.
        c["_poc_new"] = bool(poc_seen.get(cid) and c["pocs"] and not known_pocs.get(cid))
        c["poc_checked_at"] = now.isoformat(timespec="seconds") if cid in poc_checked else poc_seen.get(cid)
    return apply(store, watch["id"], ranked, removed, now.isoformat(timespec="seconds"))


class Worker:
    """수집을 맡는 백그라운드 스레드 하나. 주기가 되거나 요청이 오면 돈다."""

    def __init__(self, store: Store, client):
        self.store = store
        self.client = client
        self._cond = threading.Condition()
        last = store.get_setting("last_finished") or None
        # 켜지면 바로 확인한다. 다만 껐다 켤 때마다 요청이 몰리지 않게, 주기가 안 됐으면 못 끝낸 모듈만 확인한다.
        left = timedelta(minutes=self.interval_min()) - min(_elapsed(last, now_kst()), timedelta(days=1))
        self._all = left <= timedelta(0) or not store.news_days()
        self._requested: set[int] = {w["id"] for w in store.watches() if not w["last_synced"] or w["error"]}
        self._next = time.monotonic() + max(0.0, left.total_seconds())
        self.status = {"running": False, "current": None, "last_finished": last,
                       "error": None, "news_error": None}

    def interval_min(self) -> int:
        return max(INTERVALS[0], int(self.store.get_setting("interval_min", "0")))  # 예전에 더 짧게 정한 값도 맞춘다

    def start(self) -> None:
        threading.Thread(target=self._loop, name="sync", daemon=True).start()

    def request(self, watch_id: int | None = None) -> None:
        """watch_id 가 없으면 전체를 확인한다."""
        with self._cond:
            if watch_id is None:
                self._all = True
            else:
                self._requested.add(watch_id)
            self._cond.notify()

    def reschedule(self) -> None:
        with self._cond:
            self._next = time.monotonic() + self.interval_min() * 60
            self._cond.notify()

    def next_in_sec(self) -> int:
        return max(0, int(self._next - time.monotonic()))

    def _loop(self) -> None:
        while True:
            with self._cond:
                while not self._all and not self._requested and time.monotonic() < self._next:
                    self._cond.wait(max(1.0, self._next - time.monotonic()))
                everything = self._all or time.monotonic() >= self._next
                ids, self._requested, self._all = self._requested, set(), False
            try:
                self.run(None if everything else ids)
            except Exception as e:  # 예상 못 한 오류로 스레드가 죽으면 알림이 조용히 멈춘다
                self.status["error"] = f"{type(e).__name__}: {e}"
                print(f"[web] 확인 중 오류: {self.status['error']}")
            finally:
                self.status.update(running=False, current=None)
                if everything:
                    self.reschedule()

    def run(self, only: set[int] | None = None) -> int:
        """확인 한 번. only 가 None 이면 모든 모듈과 뉴스, 아니면 고른 모듈만."""
        self.status.update(running=True, error=None)
        if only is None:  # 뉴스는 몇 초면 끝난다. 처음 켰을 때 볼 것이 바로 생기도록 먼저 받는다
            self.status["current"] = "보안 뉴스"
            self._news()
        cfg = load_toml("scoring.toml")
        try:
            kev_map = load_kev()
        except Exception as e:
            kev_map = {}
            print(f"[web] KEV 조회 실패, 지난 값을 씁니다: {type(e).__name__}")
        total = 0
        for watch in self.store.watches():
            if only is not None and watch["id"] not in only:
                continue
            self.status["current"] = watch["name"]
            try:
                n = sync_watch(self.store, self.client, watch, cfg, kev_map)
                total += n
                print(f"[web] {watch['name']} {watch['version']}: 알림 {n}건")
            except Exception as e:  # 모듈 하나가 실패해도 나머지는 계속한다
                known = isinstance(e, nvd.InvalidApiKey)
                self.store.set_watch_error(watch["id"], f"{e} 설정에서 다시 넣어 주세요." if known else f"{type(e).__name__}: {e}")
                print(f"[web] {watch['name']} 확인 실패: {type(e).__name__}: {e}")
        webhook.deliver_pending(self.store)  # 확인 한 번에 한 번만 보내야 재시도 횟수가 헛되이 줄지 않는다
        if only is None:
            finished = now_iso()
            self.store.set_setting("last_finished", finished)
            self.status["last_finished"] = finished
        return total

    def _news(self) -> None:
        try:
            # RSS 에 남아 있는 것을 모두 쌓는다. 꺼져 있던 동안 나온 기사도 이때 채워진다.
            items, sources = fetch_all(enabled_sources())
            self.store.save_news(items, NEWS_KEEP_DAYS)
            failed = [s["name"] for s in sources if s["error"]]
            self.store.set_setting("news_failed", json.dumps(failed, ensure_ascii=False))
            self.status["news_error"] = None if items else "모든 매체에 연결하지 못했습니다"
        except Exception as e:
            self.status["news_error"] = f"{type(e).__name__}: {e}"
            print(f"[web] 뉴스 수집 실패: {self.status['news_error']}")
