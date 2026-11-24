import json
import os
import re
import subprocess
import threading

from .providers import ENDPOINTS, ReviewError


METRICS = {
    "static": {"error", "warning", "note", "none", "unspecified"},
    "packages": {"dependencies", "skipped", "advisories", "fix_available"},
    "inventory": {"components", "with_version", "with_purl"},
}


def valid_host(host):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", host):
        raise ReviewError("Use a host alias from your local SSH config.")
    return host


def validate(checks, facts):
    if not isinstance(facts, dict) or set(facts) != set(checks):
        raise ReviewError("Guest response did not match the requested checks.")
    for name, item in facts.items():
        if isinstance(item, dict) and set(item) == {"status"} and item["status"] in (
            "invalid", "missing", "unreadable", "oversize"
        ):
            continue
        fields = {"status", "sha256", "metrics"}
        if name == "packages":
            fields.add("fix_examples")
        if not isinstance(item, dict) or set(item) != fields:
            raise ReviewError("Unexpected fields in guest evidence.")
        if name == "packages":
            examples = item["fix_examples"]
            if not isinstance(examples, list) or len(examples) > 3:
                raise ReviewError("Unexpected number of fix examples.")
            for example in examples:
                if (not isinstance(example, dict) or set(example) != {"package", "advisory", "fixed_version"}
                        or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,63}", v)
                               for v in example.values())):
                    raise ReviewError("Invalid fix example.")
        metrics = item["metrics"]
        if (item["status"] != "ok" or not isinstance(item["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", item["sha256"])
                or not isinstance(metrics, dict) or set(metrics) != METRICS[name]
                or any(type(v) is not int or not 0 <= v <= 2**31 for v in metrics.values())):
            raise ReviewError("Invalid evidence digest or counters.")
    return facts


def collect(host, checks, config=None):
    command = ["ssh"]
    if config:
        command.extend(["-F", str(config)])
    command += ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ForwardX11=no",
               "-o", "PermitLocalCommand=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=8",
               valid_host(host), "vmreview-v1"]
    key_names = {name for name, _ in ENDPOINTS.values()}
    env = {k: v for k, v in os.environ.items() if k.upper() not in key_names}
    try:
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env) as process:
            timer = threading.Timer(20, process.kill)
            timer.start()
            try:
                process.stdin.write(json.dumps({"checks": checks}).encode())
                process.stdin.close()
                raw = process.stdout.read(8193)
                if len(raw) > 8192:
                    raise ReviewError("SSH response exceeded 8 KiB.")
                if process.wait():
                    raise ReviewError("SSH check failed. Verify the host key, guest account and forced command.")
            finally:
                timer.cancel()
                if process.poll() is None:
                    process.kill()
    except OSError as exc:
        raise ReviewError(f"Could not complete the OpenSSH request ({type(exc).__name__}).") from None
    try:
        return validate(checks, json.loads(raw))
    except (ValueError, RecursionError):
        raise ReviewError("Guest returned invalid JSON.") from None
