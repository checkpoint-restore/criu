#!/usr/bin/env python3
"""Compare memory in generated core dumps with the memory of the task."""

import ctypes
import mmap
import os
import signal
import struct
import subprocess
import sys
import tempfile
import traceback

PAGE = 4096
MAP_FIXED = 0x10
PT_LOAD = 1
PAGES = 8
SIZE = PAGES * PAGE
CRIU = os.environ.get("CRIU", "../../../criu/criu")
CRIU_COREDUMP = os.environ.get("CRIU_COREDUMP", "../../../coredump/coredump")


def target(case):
    # One page for the file, then the buffer
    area = mmap.mmap(-1, SIZE + PAGE, mmap.MAP_PRIVATE)
    base = ctypes.addressof(ctypes.c_char.from_buffer(area))
    for page in range(PAGES):
        off = PAGE + page * PAGE
        area[off:off + 3] = bytes([1, page, 0xa5])

    short = 0
    if case == "short-file":
        # The core must not shift the buffer, which comes after this mapping
        with open("short", "wb") as f:
            f.write(b"short")
        fd = os.open("short", os.O_RDONLY)
        libc = ctypes.CDLL(None)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                              ctypes.c_int, ctypes.c_int, ctypes.c_long]
        short = libc.mmap(base, PAGE, mmap.PROT_READ,
                          mmap.MAP_PRIVATE | MAP_FIXED, fd, 0)
        assert short == base, "mmap failed"
        os.close(fd)

    os.write(1, b"%d %d\n" % (base + PAGE, short))
    while True:
        signal.pause()


def read_core(path, addr, size):
    with open(path, "rb") as f:
        data = f.read()

    # ELF64: e_phoff is at 32, e_phnum at 56, program headers are 56 bytes
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        phdr = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
        p_type, _, offset, vaddr, _, _, memsz, _ = phdr
        if p_type == PT_LOAD and vaddr <= addr < vaddr + memsz:
            start = offset + addr - vaddr
            return data[start:start + size]

    raise LookupError("no segment at %#x" % addr)


def run(case):
    with tempfile.TemporaryDirectory() as tmp:
        imgs = os.path.join(tmp, "imgs")
        os.mkdir(imgs)
        script = os.path.abspath(__file__)
        proc = subprocess.Popen([sys.executable, script, case],
                                cwd=tmp,
                                stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                start_new_session=True)
        try:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("the target failed to start")
            buf, short = map(int, line.split())

            mem = os.open("/proc/%d/mem" % proc.pid, os.O_RDONLY)
            expected = os.pread(mem, SIZE, buf)
            os.close(mem)

            log = os.path.join(tmp, "dump.log")
            res = subprocess.run([CRIU, "dump", "-t", str(proc.pid), "-v4",
                                  "-o", log, "-D", imgs])
            if res.returncode != 0:
                with open(log) as f:
                    raise AssertionError("dump failed\n" + f.read())

            res = subprocess.run([CRIU_COREDUMP, "-i", imgs, "-o", tmp],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)
            assert res.returncode == 0, res.stdout.decode()

            core = os.path.join(tmp, "core.%d" % proc.pid)
            assert read_core(core, buf, SIZE) == expected, \
                "the buffer differs from the task"
            if short:
                assert read_core(core, short, PAGE) == \
                    b"short".ljust(PAGE, b"\0"), \
                    "the short file page differs from the task"
        finally:
            proc.kill()
            proc.wait()


def main():
    if PAGE != mmap.PAGESIZE or struct.calcsize("P") != 8:
        print("SKIP: needs 4K pages and a 64 bit python")
        return 0

    failed = 0
    for case in ["anon", "short-file"]:
        try:
            run(case)
            print("PASS", case, flush=True)
        except Exception:
            print("FAIL", case, flush=True)
            traceback.print_exc()
            failed = 1

    return failed


if __name__ == "__main__":
    if len(sys.argv) > 1:
        # Started by run() as the task to dump
        target(sys.argv[1])
    sys.exit(main())
