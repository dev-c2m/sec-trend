"""웹 화면용 HTTP 서버 (stdlib http.server). 이 PC 안(127.0.0.1)에서만 열린다.

로그인이 없으므로 다른 사이트가 브라우저를 통해 이 서버를 조작하지 못하게 막는다.
- Host 헤더가 이 서버 주소가 아니면 거부한다 (DNS rebinding).
- 값을 바꾸는 요청은 Origin 이 같고 본문이 JSON 일 때만 받는다 (CSRF).
"""
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from pipeline.collect_cve import to_output
from pipeline.collect_news import cluster
from pipeline.collectors.nvd import InvalidApiKey
from pipeline.common import ENV_PATH, OUTPUT_DIR, load_toml, now_kst, read_json, save_env
from pipeline.scoring import TIER_ORDER, sort_key
from pipeline.web import webhook
from pipeline.web.sync import INTERVALS, baseline_start, rule_for, update_watch

STATIC_DIR = Path(__file__).parent / "static"
NEWS_DIR = OUTPUT_DIR / "news"
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css"), "/favicon.svg": ("favicon.svg", "image/svg+xml"),
          "/chevron.svg": ("chevron.svg", "image/svg+xml"), "/fonts/pretendard.woff2": ("fonts/pretendard.woff2", "font/woff2")}
MAX_BODY = 64 * 1024
PAGE_SIZE = 100
NEWS_LATEST = timedelta(hours=48)
NEWS_LIMIT = 300          # 전체 기간을 볼 때 한 번에 보여주는 기사 수
NAME_RE = re.compile(r"[0-9a-z가-힣][0-9a-z가-힣 ._+\-]{1,59}")
VERSION_RE = re.compile(r"(\d[0-9A-Za-z.\-+_]{0,39})?")
CPE_RE = re.compile(r"[^\s:]{1,80}:[^\s:]{1,80}")
API_KEY_RE = re.compile(r"[0-9A-Za-z\-]{20,80}")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------- 입력 확인

def _clean_version(value) -> str:
    v = str(value or "").strip()
    if not VERSION_RE.fullmatch(v):
        raise ApiError(400, "버전은 1.24.0 처럼 숫자로 시작하게 적어 주세요.")
    return v


def _clean_tier(value) -> str:
    if value not in TIER_ORDER:
        raise ApiError(400, "알릴 등급은 S, A, B, C 중 하나여야 합니다.")
    return value


def custom_rule(name: str, cpes: list) -> dict | None:
    """화면에서 고른 제품(vendor:product)으로 매칭 규칙을 만든다. 고른 것이 없으면 None(이름으로 찾기)."""
    if not cpes:
        return None
    if len(cpes) > 20 or not all(isinstance(c, str) and CPE_RE.fullmatch(c) for c in cpes):
        raise ApiError(400, "제품 값이 올바르지 않습니다.")
    # CPE 가 아직 붙지 않은 최신 CVE 는 CNA 가 적은 제품명으로 찾는다.
    products = {c.split(":")[1].replace("\\", "").replace("_", " ").lower() for c in cpes}
    return {"keyword": name, "cpes": sorted(set(cpes)), "products": sorted(products | {name})}


def group_cpes(query: str, pairs: list[tuple[str, str]], limit: int = 10) -> list[dict]:
    """NVD 제품 사전 결과를 vendor:product 로 묶고, 검색어와 이름이 가까운 순으로 놓는다."""
    q = re.sub(r"[\s_\-]+", "", query.lower())
    ranked = []
    for (vendor, product), n in Counter(pairs).items():
        p = re.sub(r"[\s_\-\\]+", "", product.lower())
        if q not in p and q not in vendor.lower():
            continue
        closeness = 0 if p == q else 1 if p.startswith(q) else 2 if q in p else 3
        ranked.append((closeness, -n, vendor, product))
    return [{"cpe": f"{v}:{p}", "vendor": v.replace("\\", ""), "product": p.replace("\\", "").replace("_", " "),
             "versions": -n, "exact": c == 0} for c, n, v, p in sorted(ranked)[:limit]]


# ---------------------------------------------------------------- API

class Api:
    def __init__(self, store, worker, client, *, env_path: Path = ENV_PATH, key_locked: bool = False):
        self.store = store
        self.worker = worker
        self.client = client
        self.env_path = env_path
        self.key_locked = key_locked  # 운영체제 환경변수로 지정한 키. .env 보다 우선하므로 화면에서 바꿀 수 없다

    # --- 상태·설정

    def state(self, query, body):
        counts = self.store.tier_counts()
        watches = []
        for w in self.store.watches():
            rule = rule_for(w)
            watches.append({**{k: w[k] for k in ("id", "name", "version", "min_tier", "last_synced", "error")},
                            "quality": rule["quality"], "cpes": rule["cpes"], "counts": counts.get(w["id"], {}),
                            "components": rule.get("components", [])})
        return {"watches": watches, "sync": {**self.worker.status, "next_in_sec": self.worker.next_in_sec()},
                "interval_min": self.worker.interval_min(), "events": sorted(self.store.alert_events()), "nvd_key": {"hint": self.client.api_key[-4:], "locked": self.key_locked},
                "catalog": sorted(load_toml("modules.toml").get("modules", {})),
                "webhooks": sum(1 for h in self.store.webhooks() if h["enabled"])}

    def put_settings(self, query, body):
        """보낸 항목만 바꾼다."""
        interval, events = body.get("interval_min"), body.get("events")
        if interval is None and events is None:
            raise ApiError(400, "바꿀 설정이 없습니다.")
        if interval is not None and interval not in INTERVALS:
            raise ApiError(400, "확인 주기 값이 올바르지 않습니다.")
        if events is not None and not (isinstance(events, list) and all(e in list(webhook.KIND_LABEL) for e in events)):
            raise ApiError(400, "알릴 상황 값이 올바르지 않습니다.")
        if events is not None:
            self.store.set_setting("alert_events", ",".join(k for k in webhook.KIND_LABEL if k in events))
        if interval is not None:
            self.store.set_setting("interval_min", str(interval))
            self.worker.reschedule()
        return {"ok": True}

    def _save_nvd_key(self, key: str) -> dict:
        if self.key_locked:
            raise ApiError(409, "환경변수 NVD_API_KEY 로 지정한 키라 화면에서 바꿀 수 없습니다.")
        if key:
            try:
                self.client.check_api_key(key)
            except InvalidApiKey as e:
                raise ApiError(400, "NVD 가 받아들이지 않는 키입니다. 발급 메일의 활성화 링크를 열었는지, 키를 끝까지 복사했는지 확인해 주세요.") from e
            except Exception as e:
                raise ApiError(502, "NVD 에 연결하지 못해 키를 확인하지 못했습니다. 저장하지 않았으니 잠시 뒤 다시 시도해 주세요.") from e
        try:
            save_env("NVD_API_KEY", key, self.env_path)  # /cve 명령어도 같은 키를 쓴다
        except OSError as e:
            raise ApiError(500, ".env 파일에 쓰지 못했습니다. 폴더의 쓰기 권한을 확인해 주세요.") from e
        self.client.set_api_key(key)
        if any(w["error"] for w in self.store.watches()):
            self.worker.request()  # 키 때문에 실패했을 수 있으니 다음 주기를 기다리지 않고 다시 확인한다
        return {"ok": True}

    def put_nvd_key(self, query, body):
        key = str(body.get("key") or "").strip()
        if not API_KEY_RE.fullmatch(key):
            raise ApiError(400, "키 형식이 올바르지 않습니다. 발급받은 키를 그대로 붙여 넣어 주세요.")
        return self._save_nvd_key(key)

    def delete_nvd_key(self, query, body):
        return self._save_nvd_key("")

    def post_sync(self, query, body):
        self.worker.request()
        return {"ok": True}

    # --- 관심 모듈

    def suggest(self, query, body):
        q = query.get("q", "").strip().lower()
        if not NAME_RE.fullmatch(q):
            raise ApiError(400, "모듈 이름을 2글자 이상 적어 주세요.")
        modules = load_toml("modules.toml").get("modules", {})
        if q in modules:
            return {"known": True, "cpes": modules[q]["cpes"], "candidates": []}
        try:
            pairs = self.client.search_cpes(q)
        except Exception as e:
            raise ApiError(502, "NVD 제품 사전을 조회하지 못했습니다. 잠시 뒤 다시 시도해 주세요.") from e
        return {"known": False, "candidates": group_cpes(q, pairs)}

    def add_watch(self, query, body):
        name = str(body.get("name") or "").strip().lower()
        if not NAME_RE.fullmatch(name):
            raise ApiError(400, "모듈 이름은 2글자 이상, 영문·한글·숫자로 적어 주세요.")
        version, tier = _clean_version(body.get("version")), _clean_tier(body.get("min_tier", "B"))
        modules = load_toml("modules.toml").get("modules", {})
        rule = None if name in modules else custom_rule(name, body.get("cpes") or [])
        try:
            watch_id = self.store.add_watch(name, version, tier, rule, baseline_start())
        except sqlite3.IntegrityError as e:
            raise ApiError(409, "이미 등록한 모듈입니다.") from e
        self.worker.request(watch_id)
        return {"id": watch_id}

    def _watch(self, watch_id: str) -> dict:
        watch = self.store.watch(int(watch_id))
        if not watch:
            raise ApiError(404, "모듈을 찾을 수 없습니다.")
        return watch

    def patch_watch(self, query, body, watch_id):
        watch = self._watch(watch_id)
        try:
            update_watch(self.store, watch["id"], _clean_version(body.get("version", watch["version"])),
                         _clean_tier(body.get("min_tier", watch["min_tier"])))
        except sqlite3.IntegrityError as e:
            raise ApiError(409, "같은 모듈과 버전이 이미 있습니다.") from e
        return {"ok": True}

    def delete_watch(self, query, body, watch_id):
        self.store.delete_watch(self._watch(watch_id)["id"])
        return {"ok": True}

    # --- CVE

    def cves(self, query, body):
        """관심 모듈의 CVE 를 위험도 순으로. 같은 CVE 가 여러 모듈에 걸리면 한 줄로 합친다."""
        watches = {w["id"]: w for w in self.store.watches()}
        watch_id = int(query["watch"]) if query.get("watch") else None
        merged: dict[str, dict] = {}
        for row in self.store.cves(watch_id, visible_only=True):
            w = watches.get(row["watch_id"])
            if w is None:
                continue
            item = merged.setdefault(row["cve_id"], {"cve": row["data"], "watch": w, "modules": []})
            item["modules"].append({"id": w["id"], "name": w["name"], "version": w["version"],
                                    "affected": row["data"]["version_affected"]})

        text, since = query.get("q", "").strip().lower(), query.get("since", "")
        found = [i for i in merged.values()
                 if (not since or (i["cve"].get("published") or "")[:10] >= since)
                 and (not text or text in i["cve"]["id"].lower() or text in i["cve"]["description"].lower())]
        counts = Counter(i["cve"]["tier"] for i in found)   # 등급 버튼 숫자는 등급 필터를 걸기 전 기준
        tier = query.get("tier")
        cfg = load_toml("scoring.toml")
        shown = sorted((i for i in found if not tier or i["cve"]["tier"] == tier),
                       key=((lambda i: i["cve"].get("published") or "") if query.get("sort") == "new"
                            else (lambda i: sort_key(i["cve"], cfg))), reverse=query.get("sort") == "new")
        offset = max(0, int(query.get("offset") or 0))
        rules = {w_id: rule_for(w) for w_id, w in watches.items()}
        return {"total": len(shown), "counts": counts,
                "items": [{**to_output(i["cve"], rules[i["watch"]["id"]]), "modules": i["modules"]}
                          for i in shown[offset:offset + PAGE_SIZE]]}

    # --- 웹훅·알림

    def webhooks(self, query, body):
        return {"items": [{"id": h["id"], "name": h["name"], "kind": h["kind"], "enabled": bool(h["enabled"]),
                           "url": webhook.mask_url(h["url"])} for h in self.store.webhooks()]}

    def add_webhook(self, query, body):
        url, kind = str(body.get("url") or "").strip(), body.get("kind") or "auto"
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or re.search(r"\s", url) or not url.isascii():
            raise ApiError(400, "https:// 로 시작하는 웹훅 주소를 넣어 주세요.")
        if kind == "auto":
            kind = webhook.detect_kind(url)
        if kind not in webhook.KINDS:
            raise ApiError(400, "지원하지 않는 웹훅 종류입니다.")
        name = str(body.get("name") or "").strip()[:40] or {"slack": "Slack", "discord": "Discord", "json": "웹훅"}[kind]
        return {"id": self.store.add_webhook(name, kind, url), "kind": kind}

    def _hook(self, webhook_id: str) -> dict:
        hook = self.store.webhook(int(webhook_id))
        if not hook:
            raise ApiError(404, "웹훅을 찾을 수 없습니다.")
        return hook

    def patch_webhook(self, query, body, webhook_id):
        self.store.set_webhook_enabled(self._hook(webhook_id)["id"], bool(body.get("enabled")))
        return {"ok": True}

    def delete_webhook(self, query, body, webhook_id):
        self.store.delete_webhook(self._hook(webhook_id)["id"])
        return {"ok": True}

    def test_webhook(self, query, body, webhook_id):
        error = webhook.send(self._hook(webhook_id), webhook.TEST_ALERTS)
        if error:
            raise ApiError(502, f"전송 실패: {error}")
        return {"ok": True}

    def alerts(self, query, body):
        return {"items": self.store.alerts()}

    # --- 뉴스

    def news(self, query, body):
        """날짜별(YYYY-MM-DD), 최신(latest), 전체 기간(all) 뉴스. 하루 이틀 치는 비슷한 기사를 묶어 보여준다."""
        date, region, text = query.get("date") or "latest", query.get("region", ""), query.get("q", "").strip()
        reports = {p.stem for p in NEWS_DIR.glob("*.json") if DATE_RE.fullmatch(p.stem)}  # /secnews 로 만든 날
        dates = sorted(reports | set(self.store.news_days()), reverse=True)
        if date not in ("latest", "all", *dates):
            raise ApiError(404, "그 날짜의 뉴스가 없습니다.")
        find = {"region": region, "text": text}
        if date == "all":
            found = self.store.news(**find, limit=NEWS_LIMIT)
            # 묶는 규칙은 며칠 치에 맞춰져 있다. 긴 기간에 쓰면 상관없는 기사까지 한 묶음이 되어 가려진다.
            items = [{**i, "also": [], "coverage": 1} for i in found]
        else:
            found = self.store.news(**find, **({"since": (now_kst() - NEWS_LATEST).isoformat()} if date == "latest" else {"day": date}))
            items = sorted(cluster(found), key=lambda c: -c["coverage"])   # 여러 매체가 다룬 소식부터, 같으면 최신순
        digest = None
        if date in reports:
            path = NEWS_DIR / f"{date}-digest.md"
            digest = path.read_text(encoding="utf-8") if path.exists() else None
            saved = [c for c in read_json(NEWS_DIR / f"{date}.json")["items"] if (not region or c["region"] == region)
                     and text.lower() in " ".join([c["title"], c["summary"], *(a["title"] for a in c["also"])]).lower()]
            if sum(1 + len(c["also"]) for c in saved) > len(found):   # 웹을 켜 두지 않았던 날은 /secnews 쪽이 더 온전하다
                items = saved
        return {"dates": dates, "date": date, "items": items, "digest": digest, "ready": bool(dates),
                "limited": date == "all" and len(found) == NEWS_LIMIT,
                "failed": json.loads(self.store.get_setting("news_failed", "[]"))}


ROUTES = [(m, re.compile(p), name) for m, p, name in (
    ("GET", r"/api/state", "state"), ("PUT", r"/api/settings", "put_settings"), ("POST", r"/api/sync", "post_sync"),
    ("PUT", r"/api/nvd-key", "put_nvd_key"), ("DELETE", r"/api/nvd-key", "delete_nvd_key"),
    ("GET", r"/api/suggest", "suggest"), ("POST", r"/api/watches", "add_watch"),
    ("PATCH", r"/api/watches/(\d+)", "patch_watch"), ("DELETE", r"/api/watches/(\d+)", "delete_watch"),
    ("GET", r"/api/cves", "cves"), ("GET", r"/api/webhooks", "webhooks"), ("POST", r"/api/webhooks", "add_webhook"),
    ("PATCH", r"/api/webhooks/(\d+)", "patch_webhook"), ("DELETE", r"/api/webhooks/(\d+)", "delete_webhook"),
    ("POST", r"/api/webhooks/(\d+)/test", "test_webhook"), ("GET", r"/api/alerts", "alerts"),
    ("GET", r"/api/news", "news"),
)]


# ---------------------------------------------------------------- HTTP

def make_server(api: Api, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "sec-trend"
        sys_version = ""

        def log_message(self, *args):
            pass

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            is_font = ctype == "font/woff2"  # 2MB 라 화면을 열 때마다 다시 받지 않게 한다
            self.send_response(status)
            self.send_header("Content-Type", ctype if is_font else f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "max-age=31536000, immutable" if is_font else "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, data) -> None:
            self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json")

        def _check_origin(self) -> None:
            hosts = {f"{h}:{self.server.server_port}" for h in ("127.0.0.1", "localhost")}
            if self.headers.get("Host") not in hosts:
                raise ApiError(403, "허용하지 않는 주소입니다.")
            if self.command != "GET":
                origin = self.headers.get("Origin")
                if origin and origin not in {f"http://{h}" for h in hosts}:
                    raise ApiError(403, "다른 사이트에서 온 요청입니다.")
                if (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
                    raise ApiError(415, "JSON 요청만 받습니다.")

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 <= length <= MAX_BODY:
                raise ApiError(413, "요청이 너무 큽니다.")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ApiError(400, "요청 형식이 올바르지 않습니다.")
            return data

        def _handle(self) -> None:
            url = urlsplit(self.path)
            try:
                try:
                    self._check_origin()
                    body = {} if self.command == "GET" else self._body()
                except Exception:
                    self.close_connection = True  # 읽지 않은 본문이 다음 요청으로 섞이지 않게 끊는다
                    raise
                if self.command == "GET" and url.path in STATIC:
                    name, ctype = STATIC[url.path]
                    return self._send(200, (STATIC_DIR / name).read_bytes(), ctype)
                query = {k: v[-1] for k, v in parse_qs(url.query).items()}
                for method, pattern, name in ROUTES:
                    m = pattern.fullmatch(url.path)
                    if m and method == self.command:
                        return self._json(200, getattr(api, name)(query, body, *m.groups()))
                raise ApiError(404, "없는 주소입니다.")
            except ApiError as e:
                self._json(e.status, {"error": str(e)})
            except ValueError:
                self._json(400, {"error": "요청 값이 올바르지 않습니다."})
            except ConnectionError:
                pass  # 브라우저가 먼저 끊은 경우
            except Exception as e:
                print(f"[web] {self.command} {url.path} 오류: {type(e).__name__}: {e}")
                self._json(500, {"error": "서버 오류가 났습니다. 실행 창의 메시지를 확인해 주세요."})

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        # Windows 에서 SO_REUSEADDR 는 이미 쓰는 포트에도 붙어 버린다. 두 번 실행한 것을 알아채려면 꺼야 한다.
        allow_reuse_address = os.name != "nt"

        def handle_error(self, request, client_address):
            if not isinstance(sys.exc_info()[1], ConnectionError):  # 탭을 닫아 끊긴 것은 오류가 아니다
                super().handle_error(request, client_address)

    return Server(("127.0.0.1", port), Handler)
