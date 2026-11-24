import argparse
import json
import sqlite3
import sys
from contextlib import closing
from functools import partial
from pathlib import Path

from .providers import DEFAULT_WORKER, Model, ReviewError
from .review import Store, run_rounds, short
from .transport import collect, valid_host


def parser():
    cli = argparse.ArgumentParser(description="Review staged defensive reports over SSH.")
    sub = cli.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="Run a worker round or an API-guided sequence")
    show = sub.add_parser("show", help="Read a saved compact checkpoint")
    probe = sub.add_parser("check-ssh", help="Verify the guest and report availability without using a model")
    probe.add_argument("--host", required=True)
    probe.add_argument("--ssh-config", type=Path)
    live = sub.add_parser("check-model", help="Test live worker selection and interpretation on synthetic evidence")
    live.add_argument("--worker", default=DEFAULT_WORKER, metavar="PROVIDER:MODEL")
    relay = sub.add_parser("serve", help="Serve the SQLite-backed supervisor tools over MCP stdio")
    source = relay.add_mutually_exclusive_group(required=True)
    source.add_argument("--host", help="Operator-selected SSH alias")
    source.add_argument("--demo", action="store_true", help="Use synthetic reports and a scripted worker")
    relay.add_argument("--db", type=Path)
    relay.add_argument("--worker", default=DEFAULT_WORKER, metavar="PROVIDER:MODEL")
    relay.add_argument("--ssh-config", type=Path)
    for cmd in (run, show):
        cmd.add_argument("--host", required=True, help="Trusted OpenSSH host alias")
        cmd.add_argument("--db", type=Path, default=Path(".vmreview/checkpoints.sqlite3"))
    origin = run.add_mutually_exclusive_group(required=True)
    origin.add_argument("--objective", help="Start a fresh review with this question")
    origin.add_argument("--after", help="Continue from a checkpoint ID for this host")
    run.add_argument("--focus", help="Narrow this round to a specific question")
    run.add_argument("--worker", default=DEFAULT_WORKER, metavar="PROVIDER:MODEL")
    run.add_argument("--advisor", metavar="PROVIDER:MODEL", help="Optional API supervisor")
    run.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    run.add_argument("--ssh-config", type=Path, help="Optional operator-owned SSH config file")
    show.add_argument("id")
    sub.add_parser("demo", help="Exercise the review loop with offline fixture models and data")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == "demo":
        from .demo import demo
        print(json.dumps(demo(), indent=2))
        return 0
    last = None
    try:
        if args.command == "serve":
            from .relay import Relay, serve
            if args.demo:
                from .demo import FixtureModel, fixture_facts
                service = Relay(args.db or Path(".vmreview/demo.sqlite3"), "demo:fixture", FixtureModel, fixture_facts)
            else:
                host = valid_host(args.host)
                service = Relay(args.db or Path(".vmreview/checkpoints.sqlite3"), host,
                                lambda: Model.from_spec(args.worker), partial(collect, host, config=args.ssh_config))
            serve(service)
            return 0
        if args.command == "check-model":
            from .demo import check_model
            print(json.dumps(check_model(Model.from_spec(args.worker)), indent=2))
            return 0
        host = valid_host(args.host)
        if args.command == "check-ssh":
            facts = collect(host, ["static", "packages", "inventory"], config=args.ssh_config)
            print(json.dumps({k: v["status"] for k, v in facts.items()}))
            return 0
        if args.command == "show" and not args.db.is_file():
            raise ReviewError("Checkpoint database does not exist.")
        if args.command == "run" and args.rounds > 1 and not args.advisor:
            raise ReviewError("Multiple rounds require --advisor. Codex can guide individual runs with --after.")
        args.db.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(args.db)) as db:
            store = Store(db, host)
            if args.command == "show":
                print(json.dumps(store.load(args.id), indent=2))
                return 0
            worker = Model.from_spec(args.worker)
            advisor = Model.from_spec(args.advisor) if args.advisor else None
            previous = store.load(args.after) if args.after else None
            objective = previous["objective"] if previous else short(args.objective, 240)
            focus = short(args.focus, 240) if args.focus is not None else objective

            def save(packet, parent):
                nonlocal last
                last = store.save(packet, parent)
                return last

            packet, reason = run_rounds(worker, advisor, partial(collect, host, config=args.ssh_config),
                                        objective, focus, previous, args.rounds, save)
            result = {"checkpoint": packet, "stop_reason": reason}
            if advisor:
                result["advisor_usage_total"] = advisor.usage()
            print(json.dumps(result, separators=(",", ":")))
        return 0
    except (ReviewError, OSError, sqlite3.Error) as exc:
        error = {"error": str(exc)}
        if last:
            error["last_saved_checkpoint"] = last["id"]
        print(json.dumps(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
