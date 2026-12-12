#!/usr/bin/env python3
"""Branch a checkpoint twice and verify both page inheritance and contents."""
import ctypes
import mmap
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

from pycriu import criu, images

PAGE = mmap.PAGESIZE
PAGES = 1024
PE_PARENT = 1


def workload():
    data = mmap.mmap(-1, PAGE * PAGES, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    # Transparent huge pages can dirty an entire PMD on a single write.
    if Path("/sys/kernel/mm/transparent_hugepage").exists():
        data.madvise(mmap.MADV_NOHUGEPAGE)
    for i in range(PAGES):
        data[i * PAGE] = 1
    address = ctypes.addressof(ctypes.c_char.from_buffer(data))
    signals = {signal.SIGUSR1, signal.SIGUSR2, signal.SIGWINCH}
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    while True:
        Path("tmp").write_text(f"{os.getpid()} {address} {data[0]} {data[PAGE]} {sum(data[::PAGE])}")
        Path("tmp").rename("ready")
        sig = signal.sigwait(signals)
        if sig == signal.SIGWINCH:
            # Only the new child reports its state for this branch.
            if os.fork():
                signal.pause()
                os._exit(1)
            sig = signal.SIGUSR1
        data[0 if sig == signal.SIGUSR1 else PAGE] += 1


def check(pid, first, second):
    for _ in range(500):
        if Path("ready").exists():
            owner, address, a, b, total = map(int, Path("ready").read_text().split())
            Path("ready").unlink()
            assert (a, b, total) == (first, second, PAGES - 2 + first + second)
            assert pid is None or owner == pid
            return owner, address
        time.sleep(0.01)
    raise RuntimeError(f"task {pid} did not respond")


def checkpoint(directory, pid=None, parent=None, store=None):
    client = criu()
    client.use_binary(os.environ["CRIU"])
    directory = Path(directory)
    if pid:
        directory.mkdir()
        client.opts.pid = pid
    if parent:
        client.opts.parent_img = "../" + parent
    if store:
        client.opts.track_mem = True
        client.opts.pidfd_store_sk = store.fileno()
    client.opts.images_dir_fd = os.open(directory, os.O_DIRECTORY)
    client.opts.log_file = "dump.log" if pid else "restore.log"
    client.opts.log_level = 4
    try:
        if not pid:
            return client.restore().pid
        client.dump()
        os.waitpid(pid, 0)
    except Exception:
        log = directory / client.opts.log_file
        if log.exists():
            print(log.read_text()[-2000:])
        raise
    finally:
        os.close(client.opts.images_dir_fd)


def inherited(directory, pid, address):
    with open(f"{directory}/pagemap-{pid}.img", "rb") as f:
        entries = images.load(f)["entries"][1:]
    count = 0
    for entry in entries:
        if entry.get("flags", 0) & PE_PARENT:
            start = entry["vaddr"]
            end = start + (entry.get("nr_pages") or entry["compat_nr_pages"]) * PAGE
            count += max(0, min(end, address + PAGES * PAGE) - max(start, address)) // PAGE
    print(directory, "pages inherited:", count, flush=True)
    return count


def kill_worker(pid):
    # Only signal a child this test still owns, even on a failed restore.
    try:
        if os.waitpid(pid, os.WNOHANG)[0] == 0:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def run(pid):
    _, address = check(pid, 1, 1)
    checkpoint("base", pid)

    def restore(name, store=None):
        restored = checkpoint(name, store=store)
        if restored != pid:
            kill_worker(restored)
            raise RuntimeError(f"restored PID {restored}, expected {pid}")

    def branch(source, name, sig, first, second, parent=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as store:
            restore(source, store)
            os.kill(pid, sig)
            check(pid, first, second)
            checkpoint(name, pid, parent or source, store)
        assert inherited(name, pid, address) == (0 if parent else PAGES - 1)
        restore(name)
        os.kill(pid, signal.SIGUSR1)
        check(pid, first + 1, second)
        kill_worker(pid)

    branch("base", "a", signal.SIGUSR1, 2, 1)
    branch("base", "b", signal.SIGUSR2, 1, 2)
    branch("a", "grandchild", signal.SIGUSR2, 2, 2)
    # Same PID and virtual addresses but the wrong checkpoint.
    branch("a", "mismatch", signal.SIGUSR2, 2, 2, parent="base")

    # A child forked after restore has no corresponding parent pagemap.
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as store:
        restore("base", store)
        os.kill(pid, signal.SIGWINCH)
        child, _ = check(None, 2, 1)
        try:
            checkpoint("forked", pid, "base", store)
            os.waitpid(child, 0)
            assert inherited("forked", pid, address) == PAGES
            assert inherited("forked", child, address) == 0
            restore("forked")
            os.kill(child, signal.SIGUSR2)
            check(child, 2, 2)
        finally:
            kill_worker(pid)
            kill_worker(child)

    # A different process restored from the very same image reuses the PID.
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as stale, \
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as current:
        restore("base", stale)
        kill_worker(pid)
        restore("base", current)
        os.kill(pid, signal.SIGUSR1)
        check(pid, 2, 1)
        checkpoint("reused", pid, "base", stale)
        assert inherited("reused", pid, address) == 0


def main():
    # Reap detached restores before the next branch reuses the same PID.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        raise OSError("prctl")
    script = os.path.abspath(__file__)
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        proc = subprocess.Popen([sys.executable, script, "worker"], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            run(proc.pid)
        finally:
            kill_worker(proc.pid)
            proc.wait()
    print("PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["worker"]:
        workload()
    else:
        main()
