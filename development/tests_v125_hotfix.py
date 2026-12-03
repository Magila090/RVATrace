"""v0.12.5.1 regression: preserve checked cancellation through helper call chain."""
import re
import unittest
from pathlib import Path


class CancelledExceptionPropagationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (Path(__file__).parent.parent / 'ghidra_scripts/ExportArgumentFlowCalls.java').read_text(encoding='utf-8')

    def test_all_cancelled_helpers_propagate_checked_exception(self):
        for method in ('flowPrefix', 'callSites', 'inspect'):
            with self.subTest(method=method):
                self.assertRegex(self.source,
                    rf'private\s+String\s+{method}\s*\(Function\s+f\)\s*throws\s+ghidra\.util\.exception\.CancelledException')

    def test_run_handles_checked_exception(self):
        self.assertRegex(self.source, r'protected\s+void\s+run\s*\(\)\s*throws\s+Exception')

    def test_do_not_disable_cancel_checks(self):
        self.assertGreaterEqual(self.source.count('monitor.checkCancelled();'), 3)


if __name__ == '__main__':
    unittest.main()
