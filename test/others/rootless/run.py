#!/usr/bin/env python3
"""Run with unshare -Urmpfn --mount-proc python3 test/others/rootless/run.py."""

import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


here = Path(__file__).resolve().parent
criu = here.parents[2] / "criu/criu"


def wait_ready(task, marker):
    for _ in range(500):
        if Path(marker).exists():
            return
        if task.poll() is not None:
            raise RuntimeError(f"target exited with {task.returncode}")
        time.sleep(.01)
    raise TimeoutError(marker)


def dump(task, name, action="dump", mode="read", extra=(), fault=None, success=True, expect=None):
    out = Path(name)
    out.mkdir()
    args = [criu, action, "--unprivileged", "--network-lock", "skip", "--memory-dump-mode", mode,
            "-t", str(task.pid), "-D", out, "-L", work / "plugins", "-o", "dump.log", "-v4"]
    if action == "dump":
        args.extend(["--leave-running", "--external", "binfmt_misc"])
    env = os.environ.copy()
    if fault:
        env["LD_PRELOAD"] = str(work / "fault.so")
        env.update(fault)
    res = subprocess.run([*args, *extra], env=env, stderr=subprocess.PIPE, timeout=15)
    log = (out / "dump.log").read_text()
    if (res.returncode == 0) != success or res.returncode < 0 or (expect and expect not in log):
        raise RuntimeError(f"{name}: {res.returncode}\n{log[-2500:]}\n{res.stderr[-300:]}")
    if fault and ("READ_FAULT" in fault or "SHORT_TEE" in fault):
        assert b"injected" in res.stderr, res.stderr
    if action == "pre-dump":
        inventory = subprocess.check_output(["crit", "decode", "-i", out / "inventory.img"])
        assert json.loads(inventory)["entries"][0]["pre_dump_mode"] == (1 if name == "splice" else 2)
    if name == "normal":
        assert sum(p.stat().st_size for p in out.glob("pages-*.img")) > 0
    print("PASS", name, flush=True)


def test(task, kind):
    denied = {"CRIU_FAULT": "FI_PIPE_RESIZE_DENIED"}
    if kind == "read":
        dump(task, "normal")
        for fault in ("fault", "exit", "zero"):
            dump(task, fault, fault={"READ_FAULT": fault}, success=False,
                 expect="Invalid page read" if fault == "zero" else "Cannot read pages")
        dump(task, "predump", "pre-dump", fault={"READ_FAULT": "fault"})
    elif kind == "transition":
        dump(task, "fallback", "pre-dump", "splice", expect="Unable to suspend seccomp")
        task.send_signal(signal.SIGUSR1)
        wait_ready(task, "splice")
        Path("splice").unlink()
        dump(task, "splice", "pre-dump", "splice", extra=("--prev-images-dir", "../fallback"))
    elif kind == "exact":
        dump(task, "exact", fault=denied, expect="Unable to set steal pipe size")
        dump(task, "short", fault={**denied, "SHORT_TEE": "1"}, success=False, expect="Short pipe data tee")
    else:
        dump(task, "over", fault=denied, success=False, expect="into steal pipe with capacity")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        os.chdir(work)
        (work / "plugins").mkdir()
        subprocess.run(["cc", "-shared", "-fPIC", here / "fault.c", "-o", "fault.so"], check=True)
        subprocess.run(["cc", here / "target.c", "-o", "target"], check=True)
        for kind in ("read", "transition", "exact", "over"):
            Path("ready").unlink(missing_ok=True)
            with subprocess.Popen(["./target", kind], start_new_session=True, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as task:
                try:
                    wait_ready(task, "ready")
                    test(task, kind)
                except RuntimeError:
                    if kind != "over" or task.returncode != 77:
                        raise
                    print("SKIP over: initial pipe enlargement denied")
                finally:
                    if task.poll() is None:
                        os.killpg(task.pid, signal.SIGKILL)
