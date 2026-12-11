from contextlib import contextmanager
from datetime import datetime, timezone
import sqlite3

from fastapi import HTTPException


INITIAL = {"state": "new", "note": "", "actor": None, "updated_at": None, "revision": 0,
           "assignee": None, "created": None, "acknowledged": None, "resolved": None}
TRANSITIONS = {
    "new": {"in_progress"},
    "in_progress": {"in_progress", "resolved", "false_positive"},
    "resolved": {"resolved"},
    "false_positive": {"false_positive"},
}


class TriageStore:
    def __init__(self, path):
        self.path = path

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def initialize(self):
        self.path.touch(mode=0o600, exist_ok=True)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                return
            if version != 0:
                raise RuntimeError("Phiên bản cơ sở dữ liệu SOC chưa được hỗ trợ.")
            db.execute("""
                CREATE TABLE IF NOT EXISTS triage (
                    campaign_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    note TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    revision INTEGER NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS history (
                    campaign_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    note TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    PRIMARY KEY (campaign_id, revision)
                )
            """)
            for table in ("triage", "history"):
                db.execute(f"ALTER TABLE {table} ADD COLUMN assignee TEXT")
                db.execute(f"UPDATE {table} SET assignee=substr(actor, 1, 64)")
            for field in ("created", "acknowledged", "resolved"):
                db.execute(f"ALTER TABLE triage ADD COLUMN {field} TEXT")
            db.execute("""
                UPDATE triage SET
                    acknowledged=(SELECT min(updated_at) FROM history
                        WHERE history.campaign_id=triage.campaign_id AND history.state='in_progress'),
                    resolved=(SELECT min(updated_at) FROM history
                        WHERE history.campaign_id=triage.campaign_id AND history.state IN ('resolved','false_positive'))
            """)
            db.execute("CREATE INDEX IF NOT EXISTS triage_state ON triage(state)")
            db.execute("CREATE INDEX IF NOT EXISTS triage_updated ON triage(updated_at)")
            db.execute("CREATE TABLE notified (campaign_id TEXT PRIMARY KEY, delivered INT NOT NULL, checked_at INT NOT NULL)")
            db.execute("""
                CREATE TABLE health_samples (
                    epoch INT PRIMARY KEY, lag REAL, p95_ms REAL, backlog INT, bulk_errors INT
                )
            """)
            db.execute("PRAGMA user_version=1")

    def ids(self, state):
        with self.connect() as db:
            if state == "new":
                rows = db.execute("SELECT campaign_id FROM triage WHERE state != 'new' ORDER BY campaign_id")
            else:
                rows = db.execute("SELECT campaign_id FROM triage WHERE state = ? ORDER BY campaign_id", (state,))
            return [row[0] for row in rows]

    def assigned_elsewhere(self, user):
        with self.connect() as db:
            return [row[0] for row in db.execute("SELECT campaign_id FROM triage WHERE assignee != ?", (user,))]

    def changed(self, start, end):
        with self.connect() as db:
            return {row["campaign_id"]: row["updated_at"] for row in db.execute(
                "SELECT campaign_id, updated_at FROM triage WHERE updated_at >= ? AND updated_at < ?",
                (start.isoformat(), end.isoformat()))}

    def get_many(self, ids):
        if not ids:
            return {}
        result = {}
        with self.connect() as db:
            for offset in range(0, len(ids), 500):
                batch = ids[offset:offset + 500]
                marks = ",".join("?" for _ in batch)
                rows = db.execute(f"SELECT * FROM triage WHERE campaign_id IN ({marks})", batch)
                result.update((row["campaign_id"], dict(row)) for row in rows)
        return result

    def history(self, campaign_id):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM history WHERE campaign_id = ? ORDER BY revision DESC LIMIT 100",
                              (campaign_id,))
            return [dict(row) for row in rows]

    def update(self, campaign_id, change, actor, first_seen=None):
        return self.update_many([(campaign_id, change, first_seen)], actor)[0]

    def update_many(self, changes, actor):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            updated = datetime.now(timezone.utc).isoformat()
            results = []
            for campaign_id, change, first_seen in changes:
                old = db.execute("SELECT * FROM triage WHERE campaign_id = ?", (campaign_id,)).fetchone() or INITIAL
                if old["revision"] != change.revision:
                    raise HTTPException(409, "Incident đã được cập nhật. Hãy tải lại dữ liệu triage.")
                state = change.state or old["state"]
                if state != old["state"] and state not in TRANSITIONS[old["state"]]:
                    raise HTTPException(409, "Không thể chuyển một hoặc nhiều incident sang trạng thái này.")
                note = old["note"] if change.note is None else change.note.strip()
                assignee = (old["assignee"] or actor[:64]) if change.assignee is None else (change.assignee or actor[:64])
                record = (campaign_id, state, note, actor, updated, change.revision + 1, assignee)
                created = old["created"] or first_seen
                acknowledged = old["acknowledged"] or (updated if state == "in_progress" else None)
                resolved = old["resolved"] or (updated if state in {"resolved", "false_positive"} else None)
                db.execute("INSERT INTO history VALUES (?, ?, ?, ?, ?, ?, ?)", record)
                db.execute("""
                    INSERT INTO triage VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(campaign_id) DO UPDATE SET state=excluded.state, note=excluded.note,
                        actor=excluded.actor, updated_at=excluded.updated_at, revision=excluded.revision,
                        assignee=excluded.assignee, created=excluded.created,
                        acknowledged=excluded.acknowledged, resolved=excluded.resolved
                """, (*record, created, acknowledged, resolved))
                results.append(dict(db.execute("SELECT * FROM triage WHERE campaign_id = ?", (campaign_id,)).fetchone()))
            return results

    def record_health(self, epoch, health):
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO health_samples VALUES (?, ?, ?, ?, ?)",
                       (epoch, health.get("event_lag_s"), health.get("p95_ms"), health.get("pending"),
                        health.get("bulk_errors")))
            db.execute("DELETE FROM health_samples WHERE epoch < ?", (epoch - 7 * 86400,))

    def health_series(self, since):
        with self.connect() as db:
            return [dict(row) for row in db.execute("""
                SELECT * FROM health_samples WHERE epoch IN (
                    SELECT max(epoch) FROM health_samples WHERE epoch >= ? GROUP BY epoch / 300
                ) ORDER BY epoch
            """, (since,))]

    def notified(self, campaign_id):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM notified WHERE campaign_id = ?", (campaign_id,)).fetchone() is not None

    def record_notification(self, campaign_id, delivered, epoch):
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO notified VALUES (?, ?, ?)", (campaign_id, delivered, epoch))
