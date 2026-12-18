"""Exercise the Hub migration version check as a command."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECKER = Path(__file__).with_name("check-hub-migrations.py")


class HubMigrationCheckTest(unittest.TestCase):
    def run_checker(self, directory):
        return subprocess.run(
            [sys.executable, str(CHECKER), str(directory)],
            capture_output=True,
            text=True,
            check=False,
        )

    def fixture(self, *names):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        for name in names:
            (directory / name).touch()
        return directory

    def test_independent_branches_pass_but_combined_tree_fails(self):
        base = "0006_base.sql"
        left = "0007_labels.sql"
        for right in ("0007_anchor.sql", "7_anchor.sql"):
            with self.subTest(right=right):
                for names in ((base, left), (base, right)):
                    result = self.run_checker(self.fixture(*names))
                    self.assertEqual(result.returncode, 0, result.stderr)
                result = self.run_checker(self.fixture(base, left, right))
                self.assertEqual(result.returncode, 1)
                self.assertIn("Duplicate Hub migration version 7:", result.stderr)
                self.assertIn(left, result.stderr)
                self.assertIn(right, result.stderr)

    def test_distinct_versions_and_nonsql_files(self):
        directory = self.fixture("0007_labels.sql", "0009_anchor.sql", "7_notes.md")
        (directory / "7_not_a_file.sql").mkdir()
        result = self.run_checker(directory)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_and_empty_directories_fail(self):
        directory = self.fixture()
        self.assertIn("Cannot read Hub migrations", self.run_checker(directory / "missing").stderr)
        result = self.run_checker(directory)
        self.assertEqual(result.returncode, 1)
        self.assertIn("No Hub SQL migrations found", result.stderr)

    def test_malformed_versions_fail(self):
        directory = self.fixture("bad.sql", "0_zero.sql", "9223372036854775808_too_big.sql")
        result = self.run_checker(directory)
        self.assertEqual(result.returncode, 1)
        for path in directory.iterdir():
            self.assertIn(path.name, result.stderr)


if __name__ == "__main__":
    unittest.main()
