import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager, closing
from pathlib import Path
from unittest.mock import Mock

from vmreview.demo import FixtureModel, fixture_facts
from vmreview.providers import ReviewError
from vmreview.relay import Relay


class RelayTests(unittest.TestCase):
    def test_pending_request_can_retry_without_duplicate_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "relay.sqlite3"
            factory = Mock(side_effect=[ReviewError("offline"), FixtureModel()])
            relay = Relay(path, "vm", factory, fixture_facts)
            with self.assertRaisesRegex(ReviewError, "offline"):
                relay.round("first", "Check packages")
            with self.assertRaisesRegex(ReviewError, "different instructions"):
                relay.round("first", "Check inventory")
            packet = relay.round("first", "Check packages")
            self.assertEqual(relay.round("first", "Check packages"), packet)
            self.assertEqual(factory.call_count, 2)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM packets").fetchone(), (1,))
            other = Relay(path, "another-vm", factory, fixture_facts)
            with self.assertRaisesRegex(ReviewError, "unavailable"):
                other.read(packet["id"])

    def test_active_claim_and_crash_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "relay.sqlite3"
            relay = Relay(path, "vm", FixtureModel, fixture_facts)
            with closing(sqlite3.connect(path)) as db:
                with db:
                    db.execute("INSERT INTO relay_requests(host,request_id,focus,owner,lease_until) "
                               "VALUES ('vm','job','Audit','earlier',9999999999)")
                with self.assertRaisesRegex(ReviewError, "running"):
                    relay.round("job", "Audit")
                with db:
                    db.execute("UPDATE relay_requests SET lease_until=0")
                packet = relay.round("job", "Audit")
                self.assertEqual(db.execute("SELECT result_id,owner FROM relay_requests").fetchone(),
                                 (packet["id"], None))


@unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-relay.txt for the MCP round trip")
class StdioRelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_client_guides_worker_across_server_restart(self):
        import anyio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        @asynccontextmanager
        async def connect(path):
            params = StdioServerParameters(command=sys.executable, args=[
                "-m", "vmreview", "serve", "--demo", "--db", str(path)])
            with anyio.fail_after(25):
                async with stdio_client(params) as streams, ClientSession(*streams) as session:
                    await session.initialize()
                    yield session

        async def call(client, name, args):
            reply = await client.call_tool(name, args)
            self.assertFalse(reply.isError, reply.content)
            self.assertEqual(len(reply.content), 1)
            self.assertIsNone(reply.structuredContent)
            return json.loads(reply.content[0].text)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "relay.sqlite3"
            async with connect(path) as client:
                tools = await client.list_tools()
                self.assertEqual({t.name for t in tools.tools}, {"start_review", "read_checkpoint", "continue_review"})
                first = await call(client, "start_review", {"request_id": "audit-1", "objective": "Audit packages"})
            async with connect(path) as client:
                restored = await call(client, "read_checkpoint", {"checkpoint_id": first["id"]})
                self.assertEqual(restored, first)
                args = {"request_id": "audit-2", "checkpoint_id": first["id"], "focus": "Check inventory coverage"}
                child = await call(client, "continue_review", args)
                self.assertEqual(child["after"], first["id"])
                self.assertEqual(child["focus"], args["focus"])
                self.assertEqual(set(child["facts"]), {"packages", "inventory"})
                self.assertEqual(child, await call(client, "continue_review", args))
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM packets").fetchone(), (2,))
