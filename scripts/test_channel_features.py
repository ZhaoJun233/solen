"""Regression coverage for Cargo's colored integration test output."""
import runpy
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path


check_results = runpy.run_path(Path(__file__).with_name('check-channel-features.py'))['check_results']


def report(target, count):
    return (f'\x1b[1m\x1b[32m     Running\x1b[0m tests/{target}.rs (target/debug/deps/{target})\n'
            f'test result: \x1b[32mok\x1b[m. {count} passed; 0 failed; 0 ignored; 0 measured\n')


class ChannelResults(unittest.TestCase):
    def test_colored_headers_and_results(self):
        log = report('e2e_phase3b_feishu', 9) + report('e2e_phase3b_qq_official', 7)
        with redirect_stdout(StringIO()) as output:
            check_results(log)
        self.assertEqual(output.getvalue().splitlines(), [
            'e2e_phase3b_feishu: 9 passed', 'e2e_phase3b_qq_official: 7 passed'])

    def test_color_does_not_hide_duplicate_or_short_runs(self):
        feishu = report('e2e_phase3b_feishu', 9)
        qq = report('e2e_phase3b_qq_official', 7)
        for log in (feishu + feishu + qq, report('e2e_phase3b_feishu', 8) + qq):
            with self.subTest(log=log), self.assertRaises(SystemExit):
                check_results(log)
