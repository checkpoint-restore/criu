#!/usr/bin/env python3
"""Reject tty IDs that would index outside the active-pairs bitmap."""

import contextlib
import os
from pathlib import Path
import pty
import signal
import subprocess
import tempfile
import time

from pycriu import images


CRIU = Path("../../../criu/criu").resolve()
# tty_active_pairs in criu/tty.c has MAX_TTYS << 1 = 2176 bits, so valid
# tty IDs are 0..2175. Dumped pty master IDs are odd and slave IDs are even,
# so 2176 (slave) and 2177 (master) are the first IDs past the end of the
# bitmap. A slave with the odd ID 2175 would make CRIU look up its master at
# 2176, and a master with an even ID has the wrong parity as well.
OUT_OF_RANGE = "out of range"
WRONG_PARITY = "wrong parity for the driver"
INVALID_IDS = (
    ("slave", 0, 2176, OUT_OF_RANGE),
    ("master", 1, 2177, OUT_OF_RANGE),
    ("slave", 0, 2175, WRONG_PARITY),
    ("master", 1, 2176, WRONG_PARITY),
)


def run_criu(directory, action, log, *args):
    result = subprocess.run(
        [str(CRIU), action, "-D", str(directory), "-v4", "-o", log, *args],
        timeout=30,
    )
    return result.returncode, (directory / log).read_text()


def restore(directory, log):
    pidfile = directory / "restored.pid"
    try:
        result = run_criu(
            directory,
            "restore",
            log,
            "--restore-detached",
            "--restore-sibling",
            "--pidfile",
            str(pidfile),
        )
        if result[0] == 0:
            pid = int(pidfile.read_text())
            if os.waitpid(pid, os.WNOHANG) != (0, 0):
                raise RuntimeError("Restored PTY holder exited unexpectedly")
        return result
    finally:
        if pidfile.exists():
            pid = int(pidfile.read_text())
            # The restored task may have exited and been reaped already.
            with contextlib.suppress(ProcessLookupError, ChildProcessError):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            pidfile.unlink()
        # A failed sibling restore can leave a child without a pidfile, which
        # criu may still be killing. Reap it before the next restore requests
        # the same PID, but don't hang if it never exits.
        # ChildProcessError means no child is left, which ends the loop.
        deadline = time.monotonic() + 10
        with contextlib.suppress(ChildProcessError):
            while True:
                if not os.waitpid(-1, os.WNOHANG)[0]:
                    if time.monotonic() > deadline:
                        raise RuntimeError("A restored child did not exit")
                    time.sleep(0.1)


def corrupt_tty_id(directory, parity, new_id):
    path = directory / "tty-info.img"
    with path.open("rb") as stream:
        info = images.load(stream)
    # Choose an active peer (with termios), so verify_info() checks the
    # bitmap bound as well as the parity.
    tty = next(
        entry
        for entry in info["entries"]
        if entry["type"] == "PTY" and "termios" in entry and entry["id"] % 2 == parity
    )
    old_id = tty["id"]
    tty["id"] = new_id

    files_path = directory / "files.img"
    with files_path.open("rb") as stream:
        files = images.load(stream)
    references = 0
    for entry in files["entries"]:
        if entry["type"] == "TTY" and entry["tty"]["tty_info_id"] == old_id:
            entry["tty"]["tty_info_id"] = new_id
            references += 1
    if not references:
        raise RuntimeError("No file reference to the PTY being corrupted")
    with path.open("wb") as stream:
        images.dump(info, stream)
    with files_path.open("wb") as stream:
        images.dump(files, stream)


def main():
    with tempfile.TemporaryDirectory(prefix="criu-tty-info-") as scratch:
        directory = Path(scratch)
        master, slave = pty.openpty()
        try:
            # Keep both peers inside the dumped task, with no external TTYs.
            task = subprocess.Popen(
                ["sleep", "10000"],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(master, slave),
            )
        finally:
            os.close(master)
            os.close(slave)
        try:
            status, log = run_criu(directory, "dump", "dump.log", "-t", str(task.pid))
            if status != 0:
                raise RuntimeError("PTY dump failed:\n" + log)
            task.wait(timeout=10)
        finally:
            if task.poll() is None:
                task.kill()
                task.wait()

        status, log = restore(directory, "restore-control.log")
        if status != 0:
            raise RuntimeError("Unchanged-image restore failed:\n" + log)
        print("PASS: unchanged PTY image restores", flush=True)

        originals = {
            name: (directory / name).read_bytes()
            for name in ("tty-info.img", "files.img")
        }
        for peer, parity, new_id, reason in INVALID_IDS:
            for name, data in originals.items():
                (directory / name).write_bytes(data)
            corrupt_tty_id(directory, parity, new_id)
            log_name = "restore-corrupt-%s-%d.log" % (peer, new_id)
            status, log = restore(directory, log_name)
            # A failed restore alone would also accept the original out-of-bounds
            # access crashing. Require normal failure and the validation diagnostic.
            message = "Corrupted tty id %#x: %s\n" % (new_id, reason)
            if status != 1 or message not in log:
                raise RuntimeError(
                    "Expected %s tty ID %d rejection (status %d):\n%s"
                    % (peer, new_id, status, log)
                )
            print(
                "PASS: %s tty ID %d rejected with %s" % (peer, new_id, message.strip()),
                flush=True,
            )


if __name__ == "__main__":
    main()
