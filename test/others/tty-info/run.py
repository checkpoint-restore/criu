#!/usr/bin/env python3
"""Reject the first tty ID outside the active-pairs bitmap."""

import os
from pathlib import Path
import pty
import signal
import subprocess
import tempfile

from pycriu import images


CRIU = Path("../../../criu/criu").resolve()
# tty_active_pairs in criu/tty.c has MAX_TTYS << 1 = 2176 bits, so valid
# tty IDs are 0..2175. 2176 is the first ID past the end of the bitmap.
INVALID_ID = 2176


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
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
            pidfile.unlink()
        # A failed sibling restore can leave an exited child without a pidfile.
        # Reap it before the next restore requests the same PID.
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass


def corrupt_tty_id(directory, parity):
    path = directory / "tty-info.img"
    with path.open("rb") as stream:
        info = images.load(stream)
    # Dumped slave IDs are even and master IDs are odd. Choose an active
    # peer, so verify_info() must check its bitmap index in either case.
    tty = next(
        entry
        for entry in info["entries"]
        if entry["type"] == "PTY" and "termios" in entry and entry["id"] % 2 == parity
    )
    old_id = tty["id"]
    tty["id"] = INVALID_ID

    files_path = directory / "files.img"
    with files_path.open("rb") as stream:
        files = images.load(stream)
    references = 0
    for entry in files["entries"]:
        if entry["type"] == "TTY" and entry["tty"]["tty_info_id"] == old_id:
            entry["tty"]["tty_info_id"] = INVALID_ID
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
        for peer, parity in (("slave", 0), ("master", 1)):
            for name, data in originals.items():
                (directory / name).write_bytes(data)
            corrupt_tty_id(directory, parity)
            status, log = restore(directory, "restore-corrupt-%s.log" % peer)
            # A failed restore alone would also accept the original out-of-bounds
            # access crashing. Require normal failure and the validation diagnostic.
            if status != 1 or "Corrupted tty id 0x880" not in log:
                raise RuntimeError(
                    "Expected %s tty ID rejection (status %d):\n%s"
                    % (peer, status, log)
                )
            print(
                "PASS: %s tty ID 2176 rejected with Corrupted tty id 0x880" % peer,
                flush=True,
            )


if __name__ == "__main__":
    main()
