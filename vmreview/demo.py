"""Fixture inputs for the offline walkthrough and the opt-in live worker check."""

import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from guest import FILES, evidence
from .providers import DEFAULT_WORKER, ReviewError
from .review import GUIDE, PLAN, Store, review, run_rounds


class FixtureModel:
    def __init__(self):
        self.calls = 0

    def ask(self, instructions, data, limit):
        self.calls += 1
        if instructions == GUIDE:
            return {"focus": "Check inventory coverage for packages absent from the audit."}
        if instructions == PLAN:
            check = next(c for c in ("packages", "inventory", "static") if c in data["available"])
            return {"checks": [check]}
        if "static" in data["new_checks"]:
            return {"finding": "The staged SARIF report contains one warning.", "question": ""}
        if "inventory" in data["new_checks"]:
            return {"finding": "One of two listed components has a recorded version.",
                    "question": "Which component needs inventory metadata?"}
        return {"finding": "One advisory has a listed fix and one dependency was skipped.",
                "question": "Does the inventory record versions for every component?"}

    def usage(self):
        return {"model": "offline-fixture", "calls": self.calls}


def fixture_facts(checks):
    folder = Path(__file__).parents[1] / "fixtures"
    return {name: evidence(name, (folder / FILES[name]).read_bytes()) for name in checks}


def check_model(worker):
    started = time.monotonic()
    objective = "Identify a package with a recorded fix. Include its exact name and fixed version in the finding."
    identities = []

    def collect(checks):
        identities.append(worker.reported_model)
        return fixture_facts(checks)

    packet = review(worker, collect, objective, objective, {})
    identities.append(worker.reported_model)
    if "worker_note_error" in packet:
        raise ReviewError("Live interpretation failed: " + packet["worker_note_error"])
    if "packages" not in packet["facts"]:
        raise ReviewError("The live worker did not select the dependency report.")
    example = packet["facts"]["packages"]["fix_examples"][0]
    finding = packet["worker_note"]["finding"]
    for field in ("package", "fixed_version"):
        pattern = r"(?<![\w.+-])" + re.escape(example[field]) + r"(?![\w+-]|\.\w)"
        if not re.search(pattern, finding):
            raise ReviewError(f"Live interpretation did not include the fixture's exact {field}.")
    if f"{worker.provider}:{worker.name}" == DEFAULT_WORKER:
        # OpenRouter sometimes returns the dated release ID for a model alias.
        pattern = re.escape(worker.name) + r"(?:-\d{8})?"
        if any(not isinstance(model, str) or not re.fullmatch(pattern, model) for model in identities):
            raise ReviewError("The provider did not identify both replies as Inkling 2 Mini.")
    return {"mode": "live provider with synthetic evidence", "passed": True,
            "provider_reported_models": identities, "elapsed_ms": round((time.monotonic() - started) * 1000),
            "usage": worker.usage(), "checks": packet["new_checks"], "worker_note": packet["worker_note"]}


def demo():
    with closing(sqlite3.connect(":memory:")) as db:
        packet, reason = run_rounds(FixtureModel(), FixtureModel(), fixture_facts,
                                    "Assess dependency audit coverage.", "Check package advisories.",
                                    None, 2, Store(db, "fixture").save)
    return {"mode": "offline fixture", "checkpoint": packet, "stop_reason": reason}
