import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ABLATION = ROOT / "run_ablation.sh"
MATRIX = ROOT / "benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh"


class AblationNativeFuzzerTests(unittest.TestCase):
    def dry_run(self, fuzzer, groups, startup_allowance=None):
        env = os.environ.copy()
        env.update(ABLATION_DRY_RUN="1", EXECUTION_BACKEND="native",
                   ABLATION_FUZZER=fuzzer, Q1_COMMON_CALL_BUDGET="71000",
                   ABLATION_STOP_MODE="wallclock")
        if startup_allowance is not None:
            env["ABLATION_WALLCLOCK_STARTUP_ALLOWANCE_MIN"] = str(startup_allowance)
        return subprocess.run(["bash", str(ABLATION), "forked-daapd", "1", "1",
                               "--groups", groups], cwd=ROOT, env=env,
                              text=True, capture_output=True, timeout=20)

    def test_loopfuzz_q1_arm_remains_available(self):
        result = self.dry_run("loopfuzz", "q1a512")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("fuzzer=loopfuzz", result.stdout)

    def test_wallclock_outer_timeout_covers_configured_slow_startup(self):
        result = self.dry_run("loopfuzz", "q1a512", startup_allowance=25)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("[RUN_BUDGET] campaign_min=1 startup_allowance_min=25 outer_timeout_min=28",
                      result.stdout)

    def test_wallclock_startup_allowance_must_be_positive(self):
        result = self.dry_run("loopfuzz", "q1a512", startup_allowance=0)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("ABLATION_WALLCLOCK_STARTUP_ALLOWANCE_MIN", result.stderr)

    def test_ablation_rejects_other_fuzzers(self):
        for fuzzer in ("aflnet", "chatafl", "stateafl"):
            with self.subTest(fuzzer=fuzzer):
                result = self.dry_run(fuzzer, "baseline")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("LoopFuzz", result.stdout + result.stderr)

    def test_loopfuzz_only_arm_rejected_for_other_fuzzers(self):
        result = self.dry_run("aflnet", "q1a512")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("LoopFuzz", result.stdout + result.stderr)

    def test_native_matrix_accepts_loopfuzz_asset(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "lightftp/rootfs/home/ubuntu"
            (image / "experiments").mkdir(parents=True)
            (image / "loopfuzz").mkdir()
            for path in (image / "experiments/run", image / "loopfuzz/afl-fuzz"):
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_proot = fake_bin / "proot"
            fake_proot.write_text(
                "#!/bin/sh\n"
                'case " $* " in *"/usr/bin/make clean"*) exit 0 ;; '
                '*"/usr/bin/make -j"*) touch "$NATIVE_BUILD_DIR/afl-fuzz"; '
                'chmod +x "$NATIVE_BUILD_DIR/afl-fuzz"; exit 0 ;; esac\n'
                "exit 1\n")
            fake_proot.chmod(0o755)
            env = os.environ.copy()
            env.update(NATIVE_IMAGE_ROOTS=str(root),
                       RESULTS_ROOT=str(root / "results"),
                       PATH=f"{fake_bin}:{env['PATH']}")
            result = subprocess.run(["bash", str(MATRIX), "1", "1", "lightftp",
                                     "loopfuzz"], cwd=ROOT, env=env, text=True,
                                    capture_output=True, timeout=20)
            self.assertIn("[native] target=lightftp fuzzer=loopfuzz",
                          result.stdout + result.stderr)

    def test_native_stateafl_requires_dedicated_instrumented_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            standard = root / "proftpd/rootfs/home/ubuntu"
            (standard / "experiments").mkdir(parents=True)
            (standard / "stateafl").mkdir()
            for path in (standard / "experiments/run", standard / "stateafl/afl-fuzz"):
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "proot").write_text("#!/bin/sh\nexit 0\n")
            (fake_bin / "proot").chmod(0o755)
            env = os.environ.copy()
            env.update(NATIVE_IMAGE_ROOTS=str(root), RESULTS_ROOT=str(root / "results"),
                       PATH=f"{fake_bin}:{env['PATH']}")
            result = subprocess.run(["bash", str(MATRIX), "1", "1", "proftpd", "stateafl"],
                                    cwd=ROOT, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("proftpd-stateafl/rootfs", result.stderr)
            self.assertFalse((root / "results").exists())

    def test_native_loopfuzz_requires_current_source_before_starting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "lightftp/rootfs/home/ubuntu"
            (image / "experiments").mkdir(parents=True)
            (image / "loopfuzz").mkdir()
            for path in (image / "experiments/run", image / "loopfuzz/afl-fuzz"):
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "proot").write_text("#!/bin/sh\nexit 0\n")
            (fake_bin / "proot").chmod(0o755)
            env = os.environ.copy()
            env.update(NATIVE_IMAGE_ROOTS=str(root), RESULTS_ROOT=str(root / "results"),
                       NATIVE_LOOPFUZZ_SOURCE=str(root / "missing-LoopFuzz"),
                       PATH=f"{fake_bin}:{env['PATH']}")
            result = subprocess.run(["bash", str(MATRIX), "1", "1", "lightftp", "loopfuzz"],
                                    cwd=ROOT, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("missing LoopFuzz source", result.stderr)
            self.assertFalse((root / "results").exists())

    def test_native_loopfuzz_builds_current_source_before_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "lightftp/rootfs/home/ubuntu"
            (image / "experiments").mkdir(parents=True)
            (image / "loopfuzz").mkdir()
            for path in (image / "experiments/run", image / "loopfuzz/afl-fuzz"):
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            source = root / "LoopFuzz"
            source.mkdir()
            (source / "Makefile").write_text("all:\n\t@true\n")
            (source / "chat-llm.c").write_text("/* current source */\n")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "proot").write_text(
                "#!/bin/sh\n"
                'case " $* " in *"/usr/bin/make clean"*) '
                'test -f "$NATIVE_BUILD_DIR/chat-llm.c" || exit 20; '
                'cp "$NATIVE_BUILD_DIR/chat-llm.c" "$NATIVE_CAPTURE"; exit 0 ;; '
                '*"/usr/bin/make -j"*) touch "$NATIVE_BUILD_DIR/afl-fuzz"; '
                'chmod +x "$NATIVE_BUILD_DIR/afl-fuzz"; exit 0 ;; esac\n'
                "exit 1\n")
            (fake_bin / "proot").chmod(0o755)
            env = os.environ.copy()
            env.update(NATIVE_IMAGE_ROOTS=str(root), RESULTS_ROOT=str(root / "results"),
                       NATIVE_CAPTURE=str(root / "captured"),
                       NATIVE_LOOPFUZZ_SOURCE=str(source),
                       NATIVE_WORK_ROOT=str(root / "work"), PATH=f"{fake_bin}:{env['PATH']}")
            (root / "work").mkdir()
            subprocess.run(["bash", str(MATRIX), "1", "1", "lightftp", "loopfuzz"],
                           cwd=ROOT, env=env, text=True, capture_output=True)
            self.assertEqual((root / "captured").read_text(), "/* current source */\n")


if __name__ == "__main__":
    unittest.main()
