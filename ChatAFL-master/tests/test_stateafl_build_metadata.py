import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WRITER = ROOT / "benchmark/scripts/execution/write_stateafl_build_metadata.sh"


class StateAFLBuildMetadataTests(unittest.TestCase):
    def test_absolute_target_path_is_not_prefixed_by_working_directory(self):
        self.assertTrue(WRITER.is_file(), "metadata writer is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "experiments/exim/src"
            work.mkdir(parents=True)
            metadata = Path(tmp) / "stateafl-build.txt"
            result = subprocess.run(
                ["bash", str(WRITER), "/usr/exim/bin/exim", str(metadata)],
                cwd=work, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(metadata.read_text(),
                             "instrumented_target=/usr/exim/bin/exim\n")

    def test_relative_target_path_is_resolved_from_build_directory(self):
        self.assertTrue(WRITER.is_file(), "metadata writer is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "experiments/proftpd"
            work.mkdir(parents=True)
            metadata = Path(tmp) / "stateafl-build.txt"
            result = subprocess.run(
                ["bash", str(WRITER), "proftpd", str(metadata)],
                cwd=work, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(metadata.read_text(),
                             f"instrumented_target={work}/proftpd\n")

    def test_stateafl_builder_installs_and_calls_metadata_writer(self):
        script = (ROOT / "benchmark/scripts/execution/build_native_stateafl.sh").read_text()
        self.assertIn("write_stateafl_build_metadata.sh", script)
        self.assertIn('bash /tmp/write_stateafl_build_metadata.sh "$binary"', script)


if __name__ == "__main__":
    unittest.main()
