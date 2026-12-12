#!/usr/bin/env python3

"""A failed pre-dump script must fail the dump and leave the target running untraced."""

from pathlib import Path
import resource
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]


def check_post_dump_exit_code():
    with tempfile.TemporaryDirectory(prefix="criu-post-dump-exit-") as work:
        directory = Path(work)
        plugins = directory / "plugins"
        plugins.mkdir()
        script = directory / "post_dump_exit.sh"
        script.write_text('#!/bin/sh\n[ "$CRTOOLS_SCRIPT_ACTION" = "post-dump" ] && exit 42\nexit 0\n')
        script.chmod(0o755)
        target = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            result = subprocess.run([
                str(ROOT / "criu/criu"), "dump", "--no-default-config",
                "--tree", str(target.pid), "--images-dir", str(directory),
                "--log-file", "post-dump.log", "--verbosity=4", "--shell-job",
                "--libdir", str(plugins), "--action-script", str(script),
            ], timeout=30)
            log = (directory / "post-dump.log").read_text()
            assert result.returncode == 42, f"CRIU exited with {result.returncode}\n{log}"
            assert f"Script {script} exited with 42" in log, log
            assert "Post dump script passed with 42" in log, log
            assert target.poll() is None, "post-dump failure killed the target"
        finally:
            target.kill()
            target.wait(timeout=5)
    print("Post-dump script exit code PASS")


def main():
    if not __debug__:
        raise SystemExit("these checks use assert; run without python -O")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix="criu-action-script-failure-") as work:
        directory = Path(work)
        plugins = directory / "plugins"
        plugins.mkdir()
        target = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            result = subprocess.run([
                str(ROOT / "criu/criu"), "dump", "--no-default-config",
                "--tree", str(target.pid), "--images-dir", str(directory),
                "--log-file", "dump.log", "--verbosity=4", "--shell-job",
                "--libdir", str(plugins), "--action-script", "/bin/false",
            ], timeout=30)
            log = (directory / "dump.log").read_text()
            assert result.returncode == 1, f"CRIU exited with {result.returncode}\n{log}"
            assert "Pre dump script failed" in log, log
            assert "Dumping FAILED" in log, log
            assert target.poll() is None, "pre-dump failure killed the target"
            status = Path(f"/proc/{target.pid}/status").read_text()
            assert "TracerPid:\t0\n" in status, status
        finally:
            target.kill()
            target.wait(timeout=5)
    print("Pre-dump script failure PASS")
    check_post_dump_exit_code()


if __name__ == "__main__":
    main()
