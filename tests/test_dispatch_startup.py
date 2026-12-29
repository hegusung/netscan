import subprocess
import sys
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class DispatchStartupTests(unittest.TestCase):
    def test_dispatch_imports_under_forkserver(self):
        code = """
import multiprocessing
import sys
multiprocessing.set_start_method('forkserver')
sys.path.insert(0, 'scripts')
import utils.dispatch
print('dispatch-import-ok')
"""
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("dispatch-import-ok", result.stdout)

    def test_dispatch_consumes_generator_under_forkserver(self):
        code = """
import multiprocessing
import sys
multiprocessing.set_start_method('forkserver')
sys.path.insert(0, 'scripts')
from utils.dispatch import dispatch
seen = []
dispatch((item for item in (1, 2)), 2, seen.append, (), workers=1, process=False)
assert seen == [1, 2], seen
print('generator-dispatch-ok')
"""
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("generator-dispatch-ok", result.stdout)


if __name__ == "__main__":
    unittest.main()
