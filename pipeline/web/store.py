"""웹 화면이 쓰는 SQLite 저장소. 관심 모듈, 매칭된 CVE, 웹훅, 알림 기록을 담는다."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from pipeline.common import OUTPUT_DIR, now_kst
from pipeline.web.webhook import KIND_LABEL

DB_PATH = OUTPUT_DIR / "web" / "sec-trend.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS watches (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    version       TEXT NOT NULL DEFAULT '',
    min_tier      TEXT NOT NULL DEFAULT 'B',
    rule          TEXT,              -- modules.toml 에 없는 모듈의 매칭 규칙(JSON)
    created_at    TEXT NOT NULL,
    baseline_from TEXT NOT NULL,     -- 등록할 때 훑는 기간의 시작일
    last_synced   TEXT,              -- NULL 이면 아직 첫 수집 전
    error         TEXT,
    UNIQUE (name, version)
);
CREATE TABLE IF NOT EXISTS cves (
    watch_id         INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE,
    cve_id           TEXT NOT NULL,
    tier             TEXT NOT NULL,
    published        TEXT NOT NULL,
    version_affected INTEGER,        -- 1 해당, 0 해당 없음(숨김), NULL 확인 필요
    notified_tier    TEXT,           -- 이미 알렸거나 알릴 필요가 없다고 본 등급
    first_seen       TEXT NOT NULL,
    data             TEXT NOT NULL,
    PRIMARY KEY (watch_id, cve_id)
);
CREATE TABLE IF NOT EXISTS webhooks (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    url        TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY,
    watch_id   INTEGER REFERENCES watches(id) ON DELETE SET NULL,
    cve_id     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data       TEXT NOT NULL         -- 알릴 때의 내용 그대로
);
CREATE TABLE IF NOT EXISTS deliveries (
    alert_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    status     TEXT NOT NULL DEFAULT 'pending',   -- pending | sent | failed
    attempts   INTEGER NOT NULL DEFAULT 0,
    error      TEXT,
    PRIMARY KEY (alert_id, webhook_id)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def now_iso() -> str:
    return now_kst().isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path = DB_PATH):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            path.parent.chmod(0o700)  # 웹훅 주소가 들어 있어, 같은 서버의 다른 사용자가 읽지 못하게 한다
        with self.tx() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        """스레드마다 새 연결을 쓴다. 블록이 끝나면 커밋하고, 예외가 나면 되돌린다."""
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    # ------------------------------------------------------------ 설정

    def get_setting(self, key: str, default: str = "") -> str:
        with self.tx() as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                       (key, value))

    def alert_events(self) -> set[str]:
        """알릴 상황. 정한 적이 없으면 전부 알린다."""
        return set(filter(None, self.get_setting("alert_events", ",".join(KIND_LABEL)).split(",")))

    # ------------------------------------------------------------ 관심 모듈

    def add_watch(self, name: str, version: str, min_tier: str, rule: dict | None, baseline_from: str) -> int:
        with self.tx() as db:
            return db.execute(
                "INSERT INTO watches (name, version, min_tier, rule, created_at, baseline_from) VALUES (?, ?, ?, ?, ?, ?)",
                (name, version, min_tier, json.dumps(rule, ensure_ascii=False) if rule else None, now_iso(),
                 baseline_from)).lastrowid

    def watches(self) -> list[dict]:
        with self.tx() as db:
            return [dict(r) for r in db.execute("SELECT * FROM watches ORDER BY name, version")]

    def watch(self, watch_id: int) -> dict | None:
        with self.tx() as db:
            row = db.execute("SELECT * FROM watches WHERE id = ?", (watch_id,)).fetchone()
        return dict(row) if row else None

    def delete_watch(self, watch_id: int) -> None:
        with self.tx() as db:
            db.execute("DELETE FROM watches WHERE id = ?", (watch_id,))

    def set_watch_error(self, watch_id: int, error: str) -> None:
        with self.tx() as db:
            db.execute("UPDATE watches SET error = ? WHERE id = ?", (error, watch_id))

    def tier_counts(self) -> dict[int, dict[str, int]]:
        out: dict[int, dict[str, int]] = {}
        with self.tx() as db:
            for r in db.execute("SELECT watch_id, tier, COUNT(*) AS n FROM cves "
                                "WHERE version_affected IS NOT 0 GROUP BY watch_id, tier"):
                out.setdefault(r["watch_id"], {})[r["tier"]] = r["n"]
        return out

    # ------------------------------------------------------------ CVE

    def cves(self, watch_id: int | None = None, *, visible_only: bool = False) -> list[dict]:
        """행의 열 값에 저장된 CVE 데이터를 data 로 풀어 붙여 돌려준다."""
        where, args = [], []
        if watch_id is not None:
            where.append("watch_id = ?")
            args.append(watch_id)
        if visible_only:
            where.append("version_affected IS NOT 0")
        sql = "SELECT * FROM cves" + (" WHERE " + " AND ".join(where) if where else "")
        with self.tx() as db:
            return [{**dict(r), "data": json.loads(r["data"])} for r in db.execute(sql, args)]

    # ------------------------------------------------------------ 웹훅·알림

    def webhooks(self) -> list[dict]:
        with self.tx() as db:
            return [dict(r) for r in db.execute("SELECT * FROM webhooks ORDER BY id")]

    def webhook(self, webhook_id: int) -> dict | None:
        return next((w for w in self.webhooks() if w["id"] == webhook_id), None)

    def add_webhook(self, name: str, kind: str, url: str) -> int:
        with self.tx() as db:
            return db.execute("INSERT INTO webhooks (name, kind, url, created_at) VALUES (?, ?, ?, ?)",
                              (name, kind, url, now_iso())).lastrowid

    def set_webhook_enabled(self, webhook_id: int, enabled: bool) -> None:
        with self.tx() as db:
            db.execute("UPDATE webhooks SET enabled = ? WHERE id = ?", (int(enabled), webhook_id))

    def delete_webhook(self, webhook_id: int) -> None:
        with self.tx() as db:
            db.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))

    def pending(self, webhook_id: int) -> list[dict]:
        with self.tx() as db:
            rows = db.execute("SELECT a.id, a.data FROM deliveries d JOIN alerts a ON a.id = d.alert_id "
                              "WHERE d.webhook_id = ? AND d.status = 'pending' ORDER BY a.id", (webhook_id,))
            return [{"alert_id": r["id"], **json.loads(r["data"])} for r in rows]

    def mark_delivery(self, alert_ids: list[int], webhook_id: int, error: str | None, max_attempts: int) -> None:
        with self.tx() as db:
            for aid in alert_ids:
                if error is None:
                    db.execute("UPDATE deliveries SET status = 'sent', attempts = attempts + 1, error = NULL "
                               "WHERE alert_id = ? AND webhook_id = ?", (aid, webhook_id))
                else:
                    db.execute("UPDATE deliveries SET attempts = attempts + 1, error = ?, "
                               "status = CASE WHEN attempts + 1 >= ? THEN 'failed' ELSE 'pending' END "
                               "WHERE alert_id = ? AND webhook_id = ?", (error, max_attempts, aid, webhook_id))

    def alerts(self, limit: int = 100) -> list[dict]:
        with self.tx() as db:
            out = [{"id": r["id"], "watch_id": r["watch_id"], "created_at": r["created_at"], "deliveries": [],
                    **json.loads(r["data"])}
                   for r in db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))]
            by_id = {a["id"]: a for a in out}
            if out:
                for r in db.execute("SELECT d.*, w.name FROM deliveries d JOIN webhooks w ON w.id = d.webhook_id "
                                    "WHERE d.alert_id >= ?", (out[-1]["id"],)):
                    by_id[r["alert_id"]]["deliveries"].append(
                        {"webhook": r["name"], "status": r["status"], "error": r["error"]})
        return out
