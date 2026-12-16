"""SQLite JSON records. Open short transactions and share only public data."""

import json
import os
import sqlite3
import time
from contextlib import closing


class Store:
    def __init__(self, path=None):
        self.path = path or os.getenv("INTEL_DB", "intel.sqlite")
        self.sql(
            "CREATE TABLE IF NOT EXISTS records(kind TEXT,id TEXT,stamp REAL,data TEXT,PRIMARY KEY(kind,id))"
        )

    def sql(self, statement, *params):
        with closing(sqlite3.connect(self.path, timeout=15)) as conn, conn:
            return conn.execute(statement, params).fetchall()

    def put(self, kind: str, key: str, value: object):
        self.sql(
            "INSERT OR REPLACE INTO records VALUES(?,?,?,?)",
            kind,
            key,
            time.time(),
            json.dumps(value),
        )

    def get(self, kind, key, ttl=float("inf")):
        rows = self.sql(
            "SELECT data FROM records WHERE kind=? AND id=? AND stamp>?",
            kind,
            key,
            time.time() - ttl,
        )
        return json.loads(rows[0][0]) if rows else None

    def all(self, kind: str) -> list:
        return [
            json.loads(r[0])
            for r in self.sql(
                "SELECT data FROM records WHERE kind=? ORDER BY stamp DESC", kind
            )
        ]

    def prune(self, days: int):
        self.sql("DELETE FROM records WHERE stamp<?", time.time() - 86400 * days)

    def clear(self):
        self.sql("DELETE FROM records WHERE kind IN ('ai','body','robots','etag')")

    def index(self, kind: str, ttl=float("inf")) -> dict:
        """Fetch a complete cache partition with one connection."""
        return {
            key: json.loads(data)
            for key, data in self.sql(
                "SELECT id,data FROM records WHERE kind=? AND stamp>?",
                kind,
                time.time() - ttl,
            )
        }
