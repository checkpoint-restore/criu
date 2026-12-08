#!/usr/bin/env python3
"""Unprivileged regression tests for ZDTM iteration options."""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock


TEST_DIR = Path(__file__).resolve().parents[2]
ZDTM_PATH = TEST_DIR / "zdtm.py"

sys.path.insert(0, str(TEST_DIR))
spec = importlib.util.spec_from_file_location("zdtm_cli_under_test", ZDTM_PATH)
zdtm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zdtm)


def parse_cli(args):
    with mock.patch.object(
        sys, "argv", ["zdtm.py", "run", "-t", "zdtm/static/env00"] + args
    ):
        return zdtm.get_cli_args()


class TestIterationValidation(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(zdtm.os.environ)
        env.start()
        self.addCleanup(env.stop)

    def assert_rejected(self, option, args):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as ctx:
                parse_cli(args)
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn(f"argument {option}:", stderr.getvalue())

    def execute(self, args):
        opts = parse_cli(args)
        api = mock.Mock()
        api.logs.return_value = ""
        test = mock.Mock()

        with mock.patch.object(zdtm, "try_run_hook"):
            with mock.patch.object(zdtm.time, "sleep") as sleep:
                zdtm.cr(api, test, opts)

        actions = [call for call in api.method_calls if call[0] in ("dump", "restore")]
        pauses = [call.args[0] for call in sleep.call_args_list]
        return actions, pauses, test

    def test_defaults(self):
        opts = parse_cli([])
        self.assertIsNone(opts["iters"])
        self.assertIsNone(opts["pre"])
        self.assertEqual(zdtm.iter_parm(opts["iters"], 1), (range(1), 0.0))
        self.assertEqual(zdtm.iter_parm(opts["pre"], 0), (range(0), 0.0))

    def test_valid_values(self):
        for option, default, value, count, pause in (
            ("iters", 1, "0", 0, 0.0),
            ("iters", 1, "-0", 0, 0.0),
            ("iters", 1, "0:0.25", 0, 0.25),
            ("iters", 1, "1", 1, 0.0),
            ("iters", 1, "3", 3, 0.0),
            ("iters", 1, "2:0", 2, 0.0),
            ("iters", 1, "2:0.0", 2, 0.0),
            ("iters", 1, "2:0.01", 2, 0.01),
            ("iters", 1, "8:.1", 8, 0.1),
            ("iters", 1, "2:1e-2", 2, 0.01),
            ("iters", 1, " +2 : .1 ", 2, 0.1),
            ("pre", 0, "0", 0, 0.0),
            ("pre", 0, "-0", 0, 0.0),
            ("pre", 0, "0:0.25", 0, 0.25),
            ("pre", 0, "2:0.05", 2, 0.05),
            ("pre", 0, "1:-0.0", 1, 0.0),
        ):
            with self.subTest(option=option, value=value):
                opts = parse_cli([f"--{option}={value}"])
                self.assertEqual(opts[option], value)
                self.assertEqual(
                    zdtm.iter_parm(opts[option], default),
                    (range(count), pause),
                )

        self.assertEqual(parse_cli(["--iter", "2"])["iters"], "2")
        self.assertEqual(parse_cli(["--iters=1", "--iters=2"])["iters"], "2")

    def test_invalid_values(self):
        common = (
            "",
            "   ",
            "-1",
            "-5",
            "1:0:garbage",
            "1:0:0",
            "1::0",
            "1:0:",
            ":0",
            "1:",
            ":",
            "1: ",
            " :1",
            "abc",
            "1.5",
            "1e2",
            "1:abc",
            "1:1e",
            "1:-1",
            "1:-0.01",
            "1:nan",
            "1:NaN",
            "1:inf",
            "1:-inf",
            "1:Infinity",
            "1:1e309",
        )
        for option in ("--iters", "--pre"):
            for value in common:
                with self.subTest(option=option, value=value):
                    self.assert_rejected(option, [f"{option}={value}"])
                    self.assert_rejected(option, [option, value])

    def test_invalid_options_with_other_flags(self):
        for option, args in (
            ("--iters", ["--nocr", "--iters=-1"]),
            ("--iters", ["--norst", "--iters=-1"]),
            ("--pre", ["--snaps", "--pre=-1"]),
            ("--iters", ["--iters=-1", "--iters=1"]),
        ):
            with self.subTest(args=args):
                self.assert_rejected(option, args)

    def test_iteration_execution(self):
        for args, count, pause in (
            ([], 1, 0.0),
            (["--iters=0"], 0, 0.0),
            (["--iter", "0"], 0, 0.0),
            (["--iters=3"], 3, 0.0),
            (["--iters=2:0.01"], 2, 0.01),
            (["--pre=0"], 1, 0.0),
        ):
            with self.subTest(args=args):
                actions, pauses, _ = self.execute(args)
                self.assertEqual(
                    [call[0] for call in actions],
                    ["dump", "restore"] * count,
                )
                self.assertEqual(pauses, [pause] * count)

    def test_pre_dump_and_snap_execution(self):
        for snaps in (False, True):
            with self.subTest(snaps=snaps):
                args = ["--iters=2:0.01", "--pre=2:0.05"]
                if snaps:
                    args.append("--snaps")

                actions, pauses, test = self.execute(args)
                intermediate = [
                    call
                    for call in actions
                    if call[0] == "dump" and call.kwargs.get("intermediate")
                ]
                self.assertEqual(len(intermediate), 4)
                for call in intermediate:
                    self.assertEqual(call.args[0], "dump" if snaps else "pre-dump")
                    if snaps:
                        self.assertEqual(
                            call.kwargs["opts"],
                            ["--leave-running", "--track-mem"],
                        )
                self.assertEqual(
                    [call[0] for call in actions],
                    ["dump", "dump", "dump", "restore"] * 2,
                )
                self.assertEqual(pauses, [0.05, 0.05, 0.01] * 2)
                self.assertEqual(test.pre_dump_notify.call_count, 0 if snaps else 4)

    def test_explicit_pre_zero_feature_gate(self):
        opts = parse_cli(["--pre=0"])
        out = io.StringIO()
        with mock.patch.object(zdtm.criu, "check", return_value=False) as check:
            with contextlib.redirect_stdout(out):
                zdtm.run_tests(opts)

        check.assert_called_once_with("mem_dirty_track")
        self.assertIn("Tracking memory is not available", out.getvalue())

        with mock.patch.object(zdtm.criu, "check", return_value=True) as check:
            with mock.patch.object(zdtm, "Launcher", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    zdtm.run_tests(parse_cli([]))
        check.assert_called_once_with("userns")

    def test_nocr_and_norst(self):
        actions, pauses, _ = self.execute(["--nocr", "--iters=2", "--pre=1"])
        self.assertEqual(actions, [])
        self.assertEqual(pauses, [])

        actions, pauses, _ = self.execute(["--norst", "--iters=2:0.05"])
        self.assertEqual([call[0] for call in actions], ["dump", "dump"])
        for call in actions:
            self.assertEqual(call.kwargs["opts"], ["--leave-running"])
        self.assertEqual(pauses, [0.05, 0.05])

    def test_invalid_cli_exits_before_execution(self):
        for flag in ("--iters=-1", "--pre=-1", "--iters=1:0:garbage"):
            with self.subTest(flag=flag):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(ZDTM_PATH),
                        "run",
                        "-t",
                        "zdtm/static/env00",
                        flag,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)
                self.assertIn(f"argument {flag.split('=')[0]}:", proc.stderr)
                self.assertNotIn(" PASS", proc.stdout)

    def test_worker_positive_control(self):
        opts = parse_cli(["--iters=2:0.01", "--pre=1:0.02"])
        api = mock.Mock()
        api.logs.return_value = ""
        test = mock.Mock()
        test.getpid.return_value = 12345
        test.blocking.return_value = False
        out = io.StringIO()

        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.dict(zdtm.test_classes, {"mock": lambda *args: test})
            )
            stack.enter_context(mock.patch.dict(zdtm.flavors, {"h": lambda opts: None}))
            for name, value in (
                ("criu", mock.Mock(return_value=api)),
                ("get_visible_state", mock.Mock(return_value=({}, {}, {}))),
                ("check_visible_state", mock.Mock()),
                ("try_run_hook", mock.Mock()),
            ):
                stack.enter_context(mock.patch.object(zdtm, name, value))
            stack.enter_context(mock.patch.object(zdtm.time, "sleep"))
            stack.enter_context(contextlib.redirect_stdout(out))
            zdtm.do_run_test("mock/test", {}, ["h"], opts)

        self.assertIn("Test mock/test PASS", out.getvalue())
        self.assertEqual(
            [call[0] for call in api.method_calls if call[0] in ("dump", "restore")],
            ["dump", "dump", "restore"] * 2,
        )


if __name__ == "__main__":
    unittest.main()
