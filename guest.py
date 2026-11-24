"""One read-only SSH request against three administrator-staged JSON exports."""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path


ROOT = Path("vmreview/reports")
LIMIT = 4 * 1024 * 1024
FILES = {"static": "static.sarif", "packages": "pip-audit.json", "inventory": "bom.json"}
METRICS = {
    "static": ("error", "warning", "note", "none", "unspecified"),
    "packages": ("dependencies", "skipped", "advisories", "fix_available"),
    "inventory": ("components", "with_version", "with_purl"),
}


def array(value):
    if not isinstance(value, list):
        raise ValueError
    return value


def count(kind, report):
    totals = dict.fromkeys(METRICS[kind], 0)
    if kind == "static":
        if report["version"] != "2.1.0":
            raise ValueError
        for run in array(report["runs"]):
            for result in array(run.get("results", [])):
                level = result.get("level", "unspecified")
                totals[level] += 1
    elif kind == "packages":
        deps = report if isinstance(report, list) else report["dependencies"]
        for dep in array(deps):
            totals["dependencies"] += 1
            if "skip_reason" in dep:
                totals["skipped"] += 1
                continue
            for advisory in array(dep["vulns"]):
                totals["advisories"] += 1
                totals["fix_available"] += bool(array(advisory.get("fix_versions", [])))
    else:
        if report["bomFormat"] != "CycloneDX":
            raise ValueError
        for component in array(report["components"]):
            totals["components"] += 1
            totals["with_version"] += bool(component.get("version"))
            totals["with_purl"] += bool(component.get("purl"))
    return totals


def evidence(kind, raw):
    report = json.loads(raw)
    result = {"status": "ok", "sha256": hashlib.sha256(raw).hexdigest(),
              "metrics": count(kind, report)}
    if kind == "packages":
        result["fix_examples"] = []
        deps = report if isinstance(report, list) else report["dependencies"]
        for dep in deps:
            for advisory in dep.get("vulns", []):
                versions = advisory.get("fix_versions", [])
                if versions:
                    example = {"package": dep.get("name"), "advisory": advisory.get("id"),
                               "fixed_version": versions[0]}
                    if all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,63}", v)
                           for v in example.values()):
                        result["fix_examples"].append(example)
                        if len(result["fix_examples"]) == 3:
                            return result
    return result


def observe(root, kind):
    try:
        fd = os.open(root / FILES[kind], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return {"status": "invalid"}
            if info.st_size > LIMIT:
                return {"status": "oversize"}
            raw = stream.read(LIMIT + 1)
    except FileNotFoundError:
        return {"status": "missing"}
    except OSError:
        return {"status": "unreadable"}
    if len(raw) > LIMIT:
        return {"status": "oversize"}
    try:
        return evidence(kind, raw)
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        return {"status": "invalid"}


def serve(root, stream):
    raw = stream.read(257)
    if len(raw) > 256:
        raise ValueError
    request = json.loads(raw)
    if set(request) != {"checks"}:
        raise ValueError
    checks = array(request["checks"])
    if not 1 <= len(checks) <= len(FILES) or any(c not in FILES for c in checks):
        raise ValueError
    if len(set(checks)) != len(checks):
        raise ValueError
    return {c: observe(root, c) for c in checks}


if __name__ == "__main__":
    if os.environ.get("SSH_ORIGINAL_COMMAND") != "vmreview-v1":
        sys.exit("expected the vmreview-v1 SSH command")
    try:
        print(json.dumps(serve(ROOT, sys.stdin.buffer)))
    except (TypeError, ValueError, RecursionError):
        sys.exit("invalid check request")
