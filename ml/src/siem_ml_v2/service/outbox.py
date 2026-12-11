"""Durable SQLite WAL queue and checkpoint ledger."""
from dataclasses import dataclass
from hashlib import sha256
import json
import pickle
import sqlite3
import time
import zlib

from .checkpoint import decode
from .storage import scratch_path

DDL = """
CREATE TABLE IF NOT EXISTS batches (
    sequence INTEGER PRIMARY KEY, position TEXT NOT NULL, snapshot BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_times (
    sequence INTEGER PRIMARY KEY, committed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    doc_id TEXT PRIMARY KEY, index_name TEXT NOT NULL, body TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at REAL NOT NULL DEFAULT 0, last_error TEXT,
    target_id TEXT NOT NULL, operation TEXT NOT NULL, batch INTEGER NOT NULL,
    read_at REAL, scored_at REAL, sent_at REAL
);
CREATE INDEX IF NOT EXISTS outbox_ready ON outbox(state,next_retry_at,batch);
CREATE INDEX IF NOT EXISTS outbox_target ON outbox(index_name,target_id,batch) WHERE state='pending';
"""


@dataclass(frozen=True, slots=True)
class Document:
    doc_id: str
    index_name: str
    target_id: str
    operation: str
    body: dict
    read_at: float | None = None
    scored_at: float | None = None


class Outbox:
    def __init__(self, directory, *, history=2):
        self.path = scratch_path(directory) / "service.sqlite"
        self.db = sqlite3.connect(self.path, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(DDL)
        self.rejected_snapshots = 0
        self.history = history

    def close(self):
        self.db.close()

    def state_chain(self):
        chain = []
        best = []
        for row in self.db.execute("SELECT sequence,snapshot FROM batches ORDER BY sequence"):
            try:
                state = decode(row["snapshot"])
            except (ValueError, EOFError, OSError, pickle.UnpicklingError, zlib.error):
                self.rejected_snapshots += 1
                chain = []
                continue
            sequence = row["sequence"]
            if state.get("kind") != "delta":
                chain = [(sequence, state, len(row["snapshot"]))]
            elif chain and chain[-1][0] + 1 == sequence:
                chain.append((sequence, state, len(row["snapshot"])))
            else:
                chain = []
            if chain:
                best = chain.copy()
        if self.rejected_snapshots and not best:
            raise RuntimeError("no valid retained checkpoint")
        return best

    def latest(self):
        chain = self.state_chain()
        return chain[-1][1] if chain else None

    def commit(self, sequence, position, snapshot, docs):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO batches VALUES (?,?,?)", (sequence, position, snapshot))
            self.db.executemany(
                "INSERT OR IGNORE INTO outbox "
                "(doc_id,index_name,body,target_id,operation,batch,read_at,scored_at) VALUES (?,?,?,?,?,?,?,?)",
                ((d.doc_id, d.index_name, json.dumps(d.body, allow_nan=False), d.target_id,
                  d.operation, sequence, d.read_at, d.scored_at) for d in docs))
            self.db.execute("DELETE FROM batches WHERE sequence < ?", (sequence + 1 - self.history,))
        now = time.monotonic()
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO batch_times VALUES (?,?)", (sequence, now))
        return now

    def ready(self, limit, now=None):
        now = time.time() if now is None else now
        return self.db.execute("""
            SELECT entry.* FROM outbox entry
            WHERE state='pending' AND next_retry_at<=?
            AND (operation='index' OR NOT EXISTS (
                SELECT 1 FROM outbox older WHERE older.state='pending'
                AND older.index_name=entry.index_name AND older.target_id=entry.target_id
                AND older.batch<entry.batch
            ))
            ORDER BY batch,rowid LIMIT ?
        """, (now, limit)).fetchall()

    @staticmethod
    def backoff(doc_id, attempt):
        digest = sha256(f"1729:{doc_id}:{attempt}".encode()).digest()
        jitter = 0.75 + int.from_bytes(digest[:4], "big") / 2**33
        return min(60.0, 0.25 * 2**min(attempt - 1, 8)) * jitter

    def deliver(self, sink, limit, *, now=None):
        rows = self.ready(limit, now)
        if not rows:
            return 0
        statuses = sink.send(rows)
        if len(statuses) != len(rows):
            raise RuntimeError("sink returned incorrect status count")
        wall = time.time() if now is None else now
        ack = time.monotonic()
        with self.db:
            for row, status in zip(rows, statuses):
                attempts = row["attempts"] + 1
                if 200 <= status < 300:
                    state, retry, error, sent = "sent", 0, None, ack
                elif status == 429 or status >= 500:
                    state, retry, error, sent = "pending", wall + self.backoff(row["doc_id"], attempts), f"HTTP {status}", None
                else:
                    state, retry, error, sent = "dead_letter", 0, f"HTTP {status}", None
                self.db.execute(
                    "UPDATE outbox SET state=?,attempts=?,next_retry_at=?,last_error=?,sent_at=? WHERE doc_id=?",
                    (state, attempts, retry, error, sent, row["doc_id"]))
        return len(rows)

    def counts(self):
        return dict(self.db.execute("SELECT state,count(*) FROM outbox GROUP BY state"))
