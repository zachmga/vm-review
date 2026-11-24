"""Host-scoped SQLite handoffs for a local supervisor. MCP is an optional transport."""

import json
import re
import sqlite3
import time
import uuid
from contextlib import closing

from .providers import ReviewError
from .review import Store, review, short


def compact(packet):
    fields = ("id", "after", "objective", "focus", "new_checks", "facts", "remaining",
              "worker_note", "worker_note_error")
    return {name: packet[name] for name in fields if name in packet}


class Relay:
    def __init__(self, database, host, worker_factory, collect):
        self.database = database
        self.host = host
        self.worker_factory = worker_factory
        self.collect = collect
        database.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(database)) as db:
            Store(db, host)
            db.execute("""CREATE TABLE IF NOT EXISTS relay_requests (
                host TEXT NOT NULL, request_id TEXT NOT NULL, parent TEXT,
                focus TEXT NOT NULL, result_id TEXT, owner TEXT, lease_until REAL,
                PRIMARY KEY(host, request_id)
            )""")

    def read(self, checkpoint_id):
        with closing(sqlite3.connect(self.database)) as db:
            return compact(Store(db, self.host).load(checkpoint_id))

    def round(self, request_id, focus, parent=None):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", request_id):
            raise ReviewError("Use 1 to 64 letters, digits, underscores or hyphens for request_id.")
        focus = short(focus, 240)
        with closing(sqlite3.connect(self.database)) as db:
            store = Store(db, self.host)
            if parent is not None:
                store.load(parent)
            key = (self.host, request_id)
            owner = uuid.uuid4().hex
            with db:
                db.execute("""INSERT INTO relay_requests(host, request_id, parent, focus)
                              VALUES (?, ?, ?, ?) ON CONFLICT(host, request_id) DO NOTHING""",
                           (*key, parent, focus))
                saved_parent, saved_focus, result_id = db.execute(
                    "SELECT parent, focus, result_id FROM relay_requests WHERE host=? AND request_id=?",
                    key).fetchone()
                if (saved_parent, saved_focus) != (parent, focus):
                    raise ReviewError("This request_id already has different instructions.")
                if result_id is not None:
                    return compact(store.load(result_id))
                now = time.time()
                claimed = db.execute("""UPDATE relay_requests SET owner=?, lease_until=?
                                        WHERE host=? AND request_id=? AND (owner IS NULL OR lease_until<=?)""",
                                     (owner, now + 180, *key, now))
                if claimed.rowcount != 1:
                    raise ReviewError("This request is running. Retry the same request_id later.")
            # Provider and SSH calls run outside the database transaction.
            try:
                previous = store.load(saved_parent) if saved_parent else None
                worker = self.worker_factory()
                packet = review(worker, self.collect, previous["objective"] if previous else saved_focus,
                                saved_focus, previous["facts"] if previous else {})
                packet["worker_usage"] = worker.usage()
                with db:
                    result_id = store.insert(packet, previous)
                    linked = db.execute("""UPDATE relay_requests SET result_id=?, owner=NULL, lease_until=NULL
                                           WHERE host=? AND request_id=? AND owner=?""", (result_id, *key, owner))
                    if linked.rowcount != 1:
                        raise ReviewError("Another worker reclaimed this request. Retry the same request_id.")
            except BaseException:
                with db:
                    db.execute("""UPDATE relay_requests SET owner=NULL, lease_until=NULL
                                  WHERE host=? AND request_id=? AND owner=?""", (*key, owner))
                raise
            return compact(store.load(result_id))


def serve(relay):
    try:
        from mcp.server.fastmcp import FastMCP
    except ModuleNotFoundError as exc:
        raise ReviewError("Install the relay SDK with python -m pip install -r requirements-relay.txt.") from exc
    server = FastMCP("vm-review")

    @server.tool(structured_output=False)
    def start_review(request_id: str, objective: str) -> str:
        """Run one bounded worker round. Reuse the same request_id when retrying."""
        return json.dumps(relay.round(request_id, objective), separators=(",", ":"))

    @server.tool(structured_output=False)
    def read_checkpoint(checkpoint_id: str) -> str:
        """Read committed evidence and the worker note for this VM without making a model call."""
        return json.dumps(relay.read(checkpoint_id), separators=(",", ":"))

    @server.tool(structured_output=False)
    def continue_review(request_id: str, checkpoint_id: str, focus: str) -> str:
        """Record guidance and run one follow-up against remaining reports. Reuse request_id on retry."""
        return json.dumps(relay.round(request_id, focus, checkpoint_id), separators=(",", ":"))

    server.run(transport="stdio")
