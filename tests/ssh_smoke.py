"""Linux integration test using a temporary, loopback-only, key-pinned sshd."""

import getpass
import os
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from functools import partial
from pathlib import Path

from vmreview.demo import FixtureModel
from vmreview.providers import ReviewError
from vmreview.relay import Relay
from vmreview.review import Store, run_rounds
from vmreview.transport import collect


ROOT = Path(__file__).parents[1]


def exercise(tmp):
    for name in ("server", "client"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp / name)], check=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    guest_folder = tmp / "vmreview"
    guest_folder.mkdir()
    shutil.copyfile(ROOT / "guest.py", guest_folder / "guest.py")
    shutil.copytree(ROOT / "fixtures", guest_folder / "reports")
    guest = f"cd {shlex.quote(tmp.name)} && python3 -I vmreview/guest.py"
    public = (tmp / "client.pub").read_text().strip()
    (tmp / "authorized_keys").write_text(f'restrict,command="{guest}" {public}\n')
    known = tmp / "known_hosts"
    known.write_text(f"[127.0.0.1]:{port} " + (tmp / "server.pub").read_text())
    config = tmp / "client.conf"
    config.write_text(f"""Host fixture
    HostName 127.0.0.1
    Port {port}
    User {getpass.getuser()}
    IdentityFile {tmp}/client
    IdentitiesOnly yes
    UserKnownHostsFile {known}
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    BatchMode yes
""")
    server_config = tmp / "server.conf"
    server_config.write_text(f"""ListenAddress 127.0.0.1
Port {port}
HostKey {tmp}/server
PidFile {tmp}/sshd.pid
AuthorizedKeysFile {tmp}/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers {getpass.getuser()}
DisableForwarding yes
PermitTTY no
""")
    sshd = shutil.which(os.environ.get("VMREVIEW_TEST_SSHD", "sshd"))
    if not sshd:
        raise RuntimeError("Put sshd on PATH to run the loopback test.")
    with (tmp / "sshd.log").open("w") as log, subprocess.Popen(
        [sshd, "-D", "-e", "-f", str(server_config)],
        stdout=log, stderr=log,
    ) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError((tmp / "sshd.log").read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            fetch = partial(collect, "fixture", config=config)
            with closing(sqlite3.connect(":memory:")) as db:
                packet, reason = run_rounds(FixtureModel(), FixtureModel(), fetch, "Audit packages",
                                            "Review advisories", None, 2, Store(db, "fixture").save)
            assert reason == "round_limit"
            assert packet["facts"]["packages"]["metrics"]["fix_available"] == 1
            assert packet["facts"]["inventory"]["metrics"]["components"] == 2
            relay = Relay(tmp / "relay.sqlite3", "fixture", FixtureModel, fetch)
            first = relay.round("audit", "Check advisories")
            guided = relay.round("inventory", "Inspect inventory coverage", first["id"])
            assert relay.read(guided["id"])["facts"] == packet["facts"]
            assert fetch(["static"])["static"]["metrics"]["warning"] == 1
            denied = subprocess.run(["ssh", "-F", str(config), "fixture", "pwd"],
                                    capture_output=True, timeout=10)
            assert denied.returncode and not denied.stdout
            known.write_text("")
            try:
                fetch(["inventory"])
            except ReviewError:
                pass
            else:
                raise AssertionError("SSH accepted an unpinned host key")
        except Exception:
            print((tmp / "sshd.log").read_text(), file=sys.stderr)
            raise
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    # sshd checks the ownership of each authorized_keys ancestor up to the user's home.
    with tempfile.TemporaryDirectory(prefix=".vmreview-ssh-", dir=Path.home()) as folder:
        exercise(Path(folder))
    print("Passed loopback SSH review, forced-command restriction and host-key check.")
