#!/usr/bin/env python3
import os
import subprocess
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
CRIU_NS = os.path.join(REPO_ROOT, 'scripts', 'criu-ns')


def run_criu_ns(*args):
    return subprocess.run(
        [sys.executable, CRIU_NS, *args],
        capture_output=True,
        text=True,
        check=False,
    )


class CriuNsCliTest(unittest.TestCase):
    def test_no_args_usage_includes_check(self):
        res = run_criu_ns()
        self.assertEqual(res.returncode, 1)
        self.assertIn(f'{CRIU_NS} dump|pre-dump -t PID [<options>]', res.stdout)
        self.assertIn(f'{CRIU_NS} restore [<options>]', res.stdout)
        self.assertIn(f'{CRIU_NS} check [<options>]', res.stdout)

    def test_help_flags_print_usage_and_exit_zero(self):
        for flag in ('-h', '--help'):
            with self.subTest(flag=flag):
                res = run_criu_ns(flag)
                self.assertEqual(res.returncode, 0)
                self.assertIn(f'{CRIU_NS} check [<options>]', res.stdout)
                self.assertNotIn('Unsupported action', res.stdout)

    def test_unsupported_action_fails(self):
        res = run_criu_ns('unknown-action')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Unsupported action unknown-action for criu-ns', res.stdout)


if __name__ == '__main__':
    unittest.main()
