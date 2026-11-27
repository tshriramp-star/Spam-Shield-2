from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import RLock


class Store:
    def __init__(self, path: str):
        self.path = str(path)
        self.lock = RLock()
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA busy_timeout=5000;
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    category TEXT NOT NULL, url TEXT, host TEXT, risk_score INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL, action TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'extension'
                );
                PRAGMA table_info(events);
                CREATE TABLE IF NOT EXISTS whitelist (
                    id INTEGER PRIMARY KEY, host TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT OR IGNORE INTO settings(key,value) VALUES ('protection_enabled','true');
                INSERT OR IGNORE INTO settings(key,value) VALUES ('scan_history_enabled','true');
                INSERT OR IGNORE INTO settings(key,value) VALUES ('protection_mode','standard');
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    url TEXT NOT NULL,
                    host TEXT,
                    normalized_url TEXT,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
                    risk_category TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    provider_status TEXT NOT NULL,
                    threat_categories TEXT NOT NULL DEFAULT '[]',
                    cache_status TEXT NOT NULL DEFAULT 'none',
                    external_consent INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scan_history_verdict ON scan_history(verdict);
            """)
            event_columns = {row["name"] for row in db.execute("PRAGMA table_info(events)").fetchall()}
            if "rule_id" not in event_columns:
                db.execute("ALTER TABLE events ADD COLUMN rule_id INTEGER")
            if "severity" not in event_columns:
                db.execute("ALTER TABLE events ADD COLUMN severity TEXT NOT NULL DEFAULT 'info'")
            if "site_origin" not in event_columns:
                db.execute("ALTER TABLE events ADD COLUMN site_origin TEXT")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=5000")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def health_check(self) -> bool:
        with self.connect() as db:
            db.execute("SELECT 1").fetchone()
        return True

    def backup(self, destination: str) -> str:
        target = str(destination)
        with self.lock, self.connect() as source:
            with sqlite3.connect(target, timeout=5) as backup:
                source.backup(backup)
        return target

    def insert_event(self, category: str, url: str | None, host: str | None,
                     score: int, reason: str, action: str, source: str = "extension",
                     rule_id: int | None = None, severity: str = "info", site_origin: str | None = None) -> int:
        with self.lock, self.connect() as db:
            existing = db.execute("""
                SELECT id FROM events
                WHERE category=? AND ifnull(url,'')=? AND ifnull(host,'')=?
                  AND reason=? AND action=? AND source=?
                  AND created_at >= strftime('%Y-%m-%dT%H:%M:%fZ','now','-2 seconds')
                ORDER BY id DESC LIMIT 1
            """, (category, url or "", host or "", reason[:500], action[:200], source[:40])).fetchone()
            if existing:
                return int(existing[0])
            cursor = db.execute("INSERT INTO events(category,url,host,risk_score,reason,action,source,rule_id,severity,site_origin) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                (category, url, host, score, reason[:500], action[:200], source[:40], rule_id,
                                 severity[:20], site_origin))
            return int(cursor.lastrowid)

    def events(self, limit: int = 100):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]

    def events_filtered(self, limit: int = 100, category: str = "", severity: str = "", q: str = "", date_from: str = "", date_to: str = ""):
        clauses = []
        params = []
        if category:
            clauses.append("category=?")
            params.append(category)
        if severity:
            clauses.append("severity=?")
            params.append(severity)
        if q:
            clauses.append("(lower(ifnull(reason,'')) LIKE ? OR lower(ifnull(host,'')) LIKE ? OR lower(ifnull(category,'')) LIKE ?)")
            pattern = f"%{q.lower()}%"
            params.extend([pattern, pattern, pattern])
        if date_from:
            clauses.append("created_at >= ?")
            params.append(date_from)
        if date_to:
            clauses.append("created_at <= ?")
            params.append(date_to)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.append(limit)
        with self.connect() as db:
            rows = db.execute("SELECT * FROM events" + where + " ORDER BY id DESC LIMIT ?", params).fetchall()
            return [dict(row) for row in rows]

    def delete_event(self, row_id: int) -> bool:
        with self.lock, self.connect() as db:
            cursor = db.execute("DELETE FROM events WHERE id=?", (row_id,))
            return cursor.rowcount > 0

    def clear_events(self) -> int:
        with self.lock, self.connect() as db:
            cursor = db.execute("DELETE FROM events")
            return cursor.rowcount

    def statistics(self):
        with self.connect() as db:
            rows = db.execute("SELECT category, COUNT(*) AS count FROM events GROUP BY category").fetchall()
            counts = {row["category"]: row["count"] for row in rows}
            return {"total_blocked_requests": counts.get("ad_blocked", 0) + counts.get("tracker_blocked", 0),
                    "popup_attempts_blocked": counts.get("popup_blocked", 0),
                    "suspicious_urls_detected": counts.get("suspicious_url", 0),
                    "trackers_blocked": counts.get("tracker_blocked", 0),
                    "trackers_detected": counts.get("tracker_detected", 0),
                    "tracker_allowed": counts.get("tracker_allowed", 0),
                    "ads_blocked": counts.get("ad_blocked", 0), "events_total": sum(counts.values()),
                    "categories": counts}

    def tracker_statistics(self):
        with self.connect() as db:
            rows = db.execute("""
                SELECT host, category, COUNT(*) AS count
                FROM events
                WHERE category IN ('tracker_detected','tracker_blocked','tracker_allowed')
                GROUP BY host, category
                ORDER BY count DESC
            """).fetchall()
            totals = db.execute("""
                SELECT category, COUNT(*) AS count FROM events
                WHERE category IN ('tracker_detected','tracker_blocked','tracker_allowed')
                GROUP BY category
            """).fetchall()
            top = []
            seen = set()
            for row in rows:
                host = row["host"] or "unknown"
                if host not in seen:
                    seen.add(host)
                    top.append({"host": host, "count": row["count"]})
                if len(top) >= 10:
                    break
            counts = {row["category"]: row["count"] for row in totals}
            return {
                "detected": counts.get("tracker_detected", 0),
                "blocked": counts.get("tracker_blocked", 0),
                "allowed": counts.get("tracker_allowed", 0),
                "top_domains": top,
            }

    def whitelist(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM whitelist ORDER BY host")]

    def add_whitelist(self, host: str) -> int:
        with self.lock, self.connect() as db:
            db.execute("INSERT INTO whitelist(host) VALUES(?) ON CONFLICT(host) DO NOTHING", (host,))
            row = db.execute("SELECT id FROM whitelist WHERE host=?", (host,)).fetchone()
            return int(row[0])

    def is_whitelisted(self, host: str) -> bool:
        with self.connect() as db:
            return db.execute("SELECT 1 FROM whitelist WHERE host=? OR ? LIKE '%.' || host LIMIT 1", (host, host)).fetchone() is not None

    def delete_whitelist(self, row_id: int) -> bool:
        with self.lock, self.connect() as db:
            cursor = db.execute("DELETE FROM whitelist WHERE id=?", (row_id,))
            return cursor.rowcount > 0

    def scan_history_enabled(self) -> bool:
        with self.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key='scan_history_enabled'").fetchone()
            return bool(row and row[0] == "true")

    def protection_mode(self) -> str:
        with self.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key='protection_mode'").fetchone()
            return row[0] if row and row[0] in {"standard", "strict", "custom"} else "standard"

    def set_protection_mode(self, mode: str):
        if mode not in {"standard", "strict", "custom"}:
            raise ValueError("Unsupported protection mode")
        with self.lock, self.connect() as db:
            db.execute("UPDATE settings SET value=? WHERE key='protection_mode'", (mode,))

    def set_scan_history_enabled(self, enabled: bool):
        with self.lock, self.connect() as db:
            db.execute("UPDATE settings SET value=? WHERE key='scan_history_enabled'", ("true" if enabled else "false",))

    def insert_scan_history(self, url: str, host: str, normalized_url: str, verdict: str,
                            risk_score: int, risk_category: str, reasons: list[str],
                            provider_status: str, threat_categories: list[str],
                            cache_status: str, external_consent: bool) -> int:
        import json
        with self.lock, self.connect() as db:
            cursor = db.execute("""
                INSERT INTO scan_history(url,host,normalized_url,verdict,risk_score,risk_category,
                    reasons,provider_status,threat_categories,cache_status,external_consent)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """, (url[:2048], host, normalized_url[:2048], verdict, risk_score, risk_category,
                  json.dumps(reasons)[:5000], provider_status,
                  json.dumps(threat_categories)[:2000], cache_status, 1 if external_consent else 0))
            return int(cursor.lastrowid)

    def scan_history(self, limit: int = 100, verdict: str = ""):
        import json
        with self.connect() as db:
            if verdict:
                rows = db.execute("SELECT * FROM scan_history WHERE verdict=? ORDER BY id DESC LIMIT ?", (verdict, limit)).fetchall()
            else:
                rows = db.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["reasons"] = json.loads(item["reasons"])
                item["threat_categories"] = json.loads(item["threat_categories"])
                result.append(item)
            return result

    def search_scan_history(self, query: str, limit: int = 100):
        import json
        with self.connect() as db:
            pattern = f"%{query.strip().lower()}%"
            rows = db.execute("""
                SELECT * FROM scan_history
                WHERE lower(ifnull(url,'')) LIKE ? OR lower(ifnull(host,'')) LIKE ? OR lower(verdict) LIKE ?
                ORDER BY id DESC LIMIT ?
            """, (pattern, pattern, pattern, limit)).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["reasons"] = json.loads(item["reasons"])
                item["threat_categories"] = json.loads(item["threat_categories"])
                result.append(item)
            return result

    def delete_scan_history(self, row_id: int) -> bool:
        with self.lock, self.connect() as db:
            cursor = db.execute("DELETE FROM scan_history WHERE id=?", (row_id,))
            return cursor.rowcount > 0

    def clear_scan_history(self) -> int:
        with self.lock, self.connect() as db:
            cursor = db.execute("DELETE FROM scan_history")
            return cursor.rowcount

    def protection_enabled(self) -> bool:
        with self.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key='protection_enabled'").fetchone()
            return row[0] == "true"

    def set_protection(self, enabled: bool):
        with self.lock, self.connect() as db:
            db.execute("UPDATE settings SET value=? WHERE key='protection_enabled'", ("true" if enabled else "false",))