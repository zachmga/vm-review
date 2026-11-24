import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import guest
from vmreview import providers, review, transport
from vmreview.__main__ import main
from vmreview.demo import FixtureModel, check_model, demo
from vmreview.providers import Model, ReviewError


FIXTURES = Path(__file__).parents[1] / "fixtures"


class GuestTests(unittest.TestCase):
    def test_fixture_contract(self):
        for check, name in guest.FILES.items():
            item = guest.evidence(check, (FIXTURES / name).read_bytes())
            transport.validate([check], {check: item})
        self.assertEqual(item["metrics"]["with_version"], 1)
        pkg = guest.evidence("packages", (FIXTURES / guest.FILES["packages"]).read_bytes())
        self.assertEqual(pkg["fix_examples"][0]["fixed_version"], "1.1")
        self.assertEqual(pkg["metrics"]["skipped"], 1)

    def test_request_allowlist(self):
        for data in ({"checks": ["../../outside"]}, {"checks": ["static"], "cmd": "pwd"},
                     {"checks": []}, {"checks": ["static", "static"]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                guest.serve(FIXTURES, io.BytesIO(json.dumps(data).encode()))

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "POSIX guest filesystem")
    def test_filesystem_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / "bom.json"
            def status():
                return guest.observe(root, "inventory")["status"]
            self.assertEqual(status(), "missing")
            file.write_bytes(b"not json")
            self.assertEqual(status(), "invalid")
            with patch.object(guest, "LIMIT", 3):
                self.assertEqual(status(), "oversize")
            file.unlink()
            file.symlink_to(FIXTURES / "bom.json")
            self.assertEqual(status(), "unreadable")

    def test_untrusted_evidence(self):
        item = guest.evidence("static", (FIXTURES / "static.sarif").read_bytes())
        for bad in (dict(item, message="unexpected"), dict(item, sha256="x"),
                    dict(item, metrics={**item["metrics"], "error": True})):
            with self.assertRaises(ReviewError):
                transport.validate(["static"], {"static": bad})
        for host in ("-oProxyCommand=x", "host name", "host;cmd"):
            with self.assertRaises(ReviewError):
                transport.valid_host(host)


class ProviderTests(unittest.TestCase):
    def test_all_provider_contracts(self):
        for provider, (env, endpoint) in providers.ENDPOINTS.items():
            with self.subTest(provider=provider), patch.dict(os.environ, {env: "fixture-key"}), patch(
                    "urllib.request.build_opener") as opener:
                anthropic = provider == "anthropic"
                answer = '{"checks":["static"]}'
                payload = ({"content": [{"type": "text", "text": answer}],
                            "usage": {"input_tokens": 10, "output_tokens": 5}}
                           if anthropic else {"choices": [{"message": {"content": answer}}],
                                              "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
                send = opener.return_value.open
                send.return_value.__enter__.return_value.read.return_value = json.dumps(payload).encode()
                model = Model.from_spec(f"{provider}:fixture")
                self.assertEqual(model.ask("select", {"focus": "audit"}, 192), json.loads(answer))
                req = send.call_args.args[0]
                body = json.loads(req.data)
                self.assertEqual(req.full_url, endpoint)
                self.assertEqual(body["max_completion_tokens" if provider == "openai" else "max_tokens"], 192)
                self.assertEqual(model.usage()["output_tokens"], 5)
                if anthropic:
                    self.assertEqual(req.get_header("X-api-key"), "fixture-key")
                    self.assertEqual(req.get_header("Anthropic-version"), "2023-06-01")
                    self.assertEqual(body["system"], "select")
                else:
                    self.assertEqual(req.get_header("Authorization"), "Bearer fixture-key")
                    self.assertEqual(body["messages"][0]["role"], "system")

    def test_missing_key_and_bad_answers(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ReviewError):
            Model.from_spec("anthropic:fixture")
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test"}), patch("urllib.request.build_opener") as opener:
            stream = opener.return_value.open.return_value.__enter__.return_value
            for raw in (b"x" * 65537, b"broken", b'{"choices":[]}'):
                stream.read.return_value = raw
                with self.assertRaises(ReviewError):
                    Model.from_spec("openai:fixture").ask("test", {}, 20)


class ReviewTests(unittest.TestCase):
    def test_live_check_verdict_with_mocked_replies(self):
        name = "thinkingmachines/inkling-2-mini"
        for identity, finding, passed in (
            (name, "Upgrade fixture-library to 1.1.", True),
            (name + "-20261120", "Upgrade fixture-library to 1.1.", True),
            (None, "Upgrade fixture-library to 1.1.", False),
            ("other-model", "Upgrade fixture-library to 1.1.", False),
            (name, "Upgrade fixture-library to 1.10.", False),
            (name, "Upgrade fixture-library-2 to 1.1.", False),
        ):
            with self.subTest(identity=identity, finding=finding):
                worker = Model("openrouter", name, reported_model=identity)
                replies = [{"checks": ["packages"]}, {"finding": finding, "question": ""}]
                with patch.object(worker, "ask", side_effect=replies):
                    if passed:
                        self.assertTrue(check_model(worker)["passed"])
                    else:
                        with self.assertRaises(ReviewError):
                            check_model(worker)

    def test_two_round_demo(self):
        result = demo()
        packet = result["checkpoint"]
        self.assertEqual(set(packet["facts"]), {"packages", "inventory"})
        self.assertEqual(packet["advisor_usage"]["calls"], 1)
        self.assertEqual(packet["worker_usage"]["calls"], 4)
        self.assertLess(len(json.dumps(packet).encode()), 2000)

    def test_invalid_plan_never_reaches_ssh(self):
        worker, collect = MagicMock(), MagicMock()
        for answer in ({"checks": ["packages"], "shell": "pwd"}, {"checks": ["x"]},
                       {"checks": ["inventory", "inventory"]}):
            worker.ask.return_value = answer
            with self.assertRaises(ReviewError):
                review.review(worker, collect, "audit", "inventory", {})
        collect.assert_not_called()

    def test_invalid_note_preserves_evidence(self):
        worker = MagicMock()
        worker.ask.side_effect = [{"checks": ["inventory"]}, {"invalid": True}]
        packet = review.review(worker, lambda _: {"inventory": {"status": "missing"}}, "audit", "bom", {})
        self.assertIn("worker_note_error", packet)
        self.assertEqual(packet["facts"]["inventory"]["status"], "missing")

    def test_cli_resume_and_failure_recovery(self):
        def collect(host, checks, config=None):
            return {c: {"status": "missing"} for c in checks}
        with tempfile.TemporaryDirectory() as tmp, patch("vmreview.__main__.collect", collect), patch.object(
                Model, "from_spec", side_effect=lambda _: FixtureModel()):
            base = ["--db", str(Path(tmp) / "review.db"), "--host", "vm"]
            def call(*args):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = main(list(args))
                return code, json.loads((err if code else out).getvalue())
            code, first = call("run", *base, "--objective", "audit")
            self.assertEqual(code, 0)
            key = first["checkpoint"]["id"]
            _, second = call("run", *base, "--after", key, "--focus", "inventory")
            self.assertEqual(second["checkpoint"]["after"], key)
            self.assertEqual(call("show", *base, key)[1], first["checkpoint"])
            self.assertEqual(call("show", *base, "--host", "other", key)[0], 1)
            with patch.object(FixtureModel, "ask", autospec=True) as ask:
                ask.side_effect = [{"checks": ["static"]}, {"finding": "missing", "question": ""},
                                   {"wrong": "decision"}]
                code, err = call("run", *base, "--objective", "audit", "--rounds", "2", "--advisor", "a:b")
                self.assertEqual(code, 1)
                self.assertEqual(call("show", *base, err["last_saved_checkpoint"])[1]["new_checks"], ["static"])

    def test_advisor_can_stop_early(self):
        advisor = MagicMock()
        advisor.ask.return_value = {"stop": True}
        advisor.usage.return_value = {"calls": 0}
        with closing(sqlite3.connect(":memory:")) as db:
            packet, reason = review.run_rounds(FixtureModel(), advisor, lambda _: {"packages": {"status": "missing"}},
                                                "audit", "packages", None, 3, review.Store(db, "vm").save)
        self.assertEqual(reason, "advisor_stop")
        self.assertIsNone(packet["after"])


if __name__ == "__main__":
    unittest.main()
