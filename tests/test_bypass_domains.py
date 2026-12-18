from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "compile_bypass_domains.py"
SPEC = importlib.util.spec_from_file_location("compile_bypass_domains", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class BypassDomainTests(unittest.TestCase):
    def test_exact_wildcard_and_idna_domains(self):
        self.assertEqual(MODULE.compile_line("example.org"), r"^example\.org$")
        self.assertEqual(
            MODULE.compile_line("*.example.org"), r"(^|.*\.)example\.org$")
        self.assertEqual(
            MODULE.compile_line("пример.рф"), r"^xn\-\-e1afmkfd\.xn\-\-p1ai$")

    def test_rejects_url_instead_of_domain(self):
        with self.assertRaisesRegex(ValueError, "without scheme"):
            MODULE.compile_line("https://example.org/path")

    def test_compiler_writes_sentinel_for_empty_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "bypass.txt"
            output = Path(temporary) / "compiled.txt"
            source.write_text("# no bypass entries\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(source), str(output)],
                check=False, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(encoding="utf-8"), "^$\n")

    def test_compiler_reports_source_line(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "bypass.txt"
            output = Path(temporary) / "compiled.txt"
            source.write_text("example.org\nnot a domain\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(source), str(output)],
                check=False, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("line 2", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
