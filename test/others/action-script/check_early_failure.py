#!/usr/bin/env python3

"""Check pre-dump and post-dump script failures and target survival."""

from pathlib import Path
import resource
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]


def check_post_dump(commands, expected_code):
    with tempfile.TemporaryDirectory(prefix="criu-post-dump-exit-") as work:
        directory = Path(work)
        plugins = directory / "plugins"
        plugins.mkdir()
        args = []
        messages = []
        for index, (command, message) in enumerate(commands):
            script = directory / f"post_dump_{index}.sh"
            script.write_text(f'#!/bin/sh\n[ "$CRTOOLS_SCRIPT_ACTION" = "post-dump" ] || exit 0\n{command}\n')
            script.chmod(0o755)
            # add_script() prepends each script, so pass them in reverse execution order.
            args[:0] = ["--action-script", str(script)]
            messages.append(f"Script {script} {message}")
        target = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            result = subprocess.run([
                str(ROOT / "criu/criu"), "dump", "--no-default-config",
                "--tree", str(target.pid), "--images-dir", str(directory),
                "--log-file", "post-dump.log", "--verbosity=4", "--shell-job",
                "--libdir", str(plugins), *args,
            ], timeout=30)
            log = (directory / "post-dump.log").read_text()
            assert result.returncode == expected_code, f"CRIU exited with {result.returncode}\n{log}"
            for message in messages:
                assert message in log, log
            assert f"Post dump script passed with {expected_code}" in log, log
            assert target.poll() is None, "post-dump failure killed the target"
        finally:
            target.kill()
            target.wait(timeout=5)
    print(f"Post-dump script status {expected_code} PASS")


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
    check_post_dump([("exit 42", "exited with 42")], 42)
    # A later failure must not overwrite the first nonzero exit code.
    check_post_dump([("exit 42", "exited with 42"), ("exit 7", "exited with 7")], 42)
    check_post_dump([("kill -KILL $$", "killed by signal 9")], 1)


if __name__ == "__main__":
    main()
