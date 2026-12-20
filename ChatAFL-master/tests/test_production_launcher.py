import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ProductionLauncherTests(unittest.TestCase):
    def test_production_uses_current_dispatch_and_reports_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("run.sh", "run_dev.sh"):
                shutil.copy2(ROOT / name, root / name)
            execution = root / "benchmark/scripts/execution"
            execution.mkdir(parents=True)
            shutil.copy2(ROOT / "benchmark/scripts/execution/matrix_contract.sh",
                         execution / "matrix_contract.sh")
            shutil.copy2(ROOT / "benchmark/scripts/execution/execution_backend.sh",
                         execution / "execution_backend.sh")
            for name in ("matrix_targets.tsv", "matrix_fuzzers.tsv"):
                shutil.copy2(ROOT / "benchmark/scripts/execution" / name, execution / name)
            analysis = root / "benchmark/scripts/analysis"
            analysis.mkdir()
            (analysis / "run_summary.py").write_text("")
            (execution / "placeholder.py").write_text("")
            delegate = execution / "profuzzbench_exec_all_dev.sh"
            delegate.write_text('#!/bin/bash\nprintf "mode=%s args=%s duration=%s\\n" "$CHATAFL_EXECUTION_MODE" "$*" "$TIMEOUT"\nexit 7\n')
            delegate.chmod(0o755)
            env = os.environ.copy()
            env.update(CHATAFL_NO_LLM="1", EXECUTION_BACKEND="docker")
            result = subprocess.run(["bash", str(root / "run.sh"), "1", "2", "proftpd", "stateafl"],
                                    cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
            self.assertIn("mode=image args=proftpd stateafl duration=120", result.stdout)


if __name__ == "__main__":
    unittest.main()
