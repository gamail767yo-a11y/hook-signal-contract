"""Smoke test the exact command from the README, independent of caller cwd."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MoveOneLogLineTests(unittest.TestCase):
    def test_route_changes_but_delivery_remains_unknown(self):
        with TemporaryDirectory(prefix="log demo ") as tmp:
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "examples" / "move_one_log_line.py")],
                cwd=tmp, env={**os.environ, "TMPDIR": tmp},
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(list(Path(tmp).iterdir()), [])
        rows = [[part.strip() for part in line.split("|")]
                for line in result.stdout.splitlines()
                if line.startswith(("stdout", "stderr"))]
        self.assertEqual(len(rows), 2)
        before, after = rows
        self.assertEqual(before[0], "stdout")
        self.assertEqual(after[0], "stderr")
        self.assertEqual(before[2:], ["malformed", "unknown", "unknown"])
        self.assertEqual(after[2:], ["structured", "model_context", "unknown"])
        before_out, before_err = map(int, before[1].split("/"))
        after_out, after_err = map(int, after[1].split("/"))
        self.assertEqual(before_err, 0)
        self.assertGreater(after_out, 0)
        self.assertGreater(after_err, 0)
        self.assertEqual(before_out, after_out + after_err)
