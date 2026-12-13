#!/usr/bin/env python3
"""Reject a TCP stream image whose unsent length exceeds the send queue."""

import base64
import os
import signal
import socket
import subprocess
import tempfile
from pathlib import Path

from pycriu import images

CRIU = Path("../../../criu/criu").resolve()
# Bytes put into the crafted send queue.
OUTQ = b"ABCDEFGH"


def run_criu(directory, action, log, *args):
    result = subprocess.run(
        [
            str(CRIU),
            action,
            "-D",
            str(directory),
            "-v4",
            "-o",
            log,
            "--tcp-established",
            *args,
        ],
        timeout=30,
        check=False,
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
                raise RuntimeError("Restored socket holder exited unexpectedly")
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
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass


def set_queue_lengths(directory, outq_len, unsq_len):
    path = sorted(directory.glob("tcp-stream-*.img"))[0]
    with path.open("rb") as stream:
        img = images.load(stream)
    entry = img["entries"][0]
    entry["outq_len"] = outq_len
    entry["unsq_len"] = unsq_len
    # The added bytes start at the original send sequence, as the peer expects.
    entry["outq_seq"] = (entry["outq_seq"] + outq_len) % (1 << 32)
    entry["extra"]["outq"] = base64.b64encode(OUTQ[:outq_len]).decode()
    with path.open("wb") as stream:
        images.dump(img, stream)


def main():
    # zdtm_ct runs us in a new network namespace, where lo is down.
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    with tempfile.TemporaryDirectory(prefix="criu-tcp-unsq-") as scratch:
        directory = Path(scratch)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        listener.close()
        try:
            # Keep both ends of the connection inside the dumped task.
            task = subprocess.Popen(
                ["sleep", "10000"],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(client.fileno(), server.fileno()),
            )
        finally:
            client.close()
            server.close()
        try:
            status, log = run_criu(directory, "dump", "dump.log", "-t", str(task.pid))
            if status != 0:
                raise RuntimeError("TCP dump failed:\n" + log)
            task.wait(timeout=10)
        finally:
            if task.poll() is None:
                task.kill()
                task.wait()

        original = {p.name: p.read_bytes() for p in directory.glob("tcp-stream-*.img")}

        status, log = restore(directory, "restore-control.log")
        if status != 0:
            raise RuntimeError("Unchanged-image restore failed:\n" + log)
        print("PASS: unchanged TCP image restores", flush=True)

        for outq_len, unsq_len in ((8, 8), (8, 9), (0, 1), (8, (1 << 32) - 1)):
            for name, data in original.items():
                (directory / name).write_bytes(data)
            set_queue_lengths(directory, outq_len, unsq_len)
            status, log = restore(directory, "restore-%d-%d.log" % (outq_len, unsq_len))
            if unsq_len == outq_len:
                if status != 0:
                    raise RuntimeError("Equal-length queue restore failed:\n" + log)
                print(
                    "PASS: nonempty TCP queue with unsq_len == outq_len restores",
                    flush=True,
                )
                continue
            expected = "Corrupted TCP stream image: unsq_len %d > outq_len %d" % (
                unsq_len,
                outq_len,
            )
            # Without the check, restore either reads past the send-queue
            # buffer or accepts the image. Require the validation error.
            if status != 1 or expected not in log:
                raise RuntimeError(
                    "Expected unsq_len rejection (status %d):\n%s" % (status, log)
                )
            print("PASS: " + expected, flush=True)


if __name__ == "__main__":
    main()
