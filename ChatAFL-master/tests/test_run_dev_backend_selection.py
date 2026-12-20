import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "benchmark/scripts/execution/execution_backend.sh"


class RunDevBackendSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.native_roots = self.base / "native-rootfs"
        self.native_roots.mkdir()

        timeout = Path("/usr/bin/timeout")
        if not timeout.exists():
            timeout = Path("/bin/timeout")
        if timeout.exists():
            (self.bin / "timeout").symlink_to(timeout)

        self.env = os.environ.copy()
        self.env.update(
            {
                "PATH": str(self.bin),
                "NATIVE_IMAGE_ROOTS": str(self.native_roots),
            }
        )

    def add_command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)
        return path

    def resolve(self, requested="auto"):
        return subprocess.run(
            [
                "/bin/bash",
                "-c",
                'source "$1"; execution_backend_resolve "$2"',
                "backend-test",
                str(RESOLVER),
                requested,
            ],
            cwd=ROOT,
            env=self.env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
            check=False,
        )

    def test_auto_prefers_reachable_docker_over_native(self):
        self.add_command("docker", '[[ "$1" == info ]] && exit 0\nexit 9\n')
        self.add_command("proot", "exit 0\n")

        result = self.resolve()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.strip(), "docker")

    def test_auto_falls_back_to_native_when_docker_daemon_is_unreachable(self):
        self.add_command("docker", '[[ "$1" == info ]] && exit 1\nexit 9\n')
        self.add_command("proot", "exit 0\n")

        result = self.resolve()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.strip(), "native")

    def test_explicit_native_selection_overrides_reachable_docker(self):
        self.add_command("docker", '[[ "$1" == info ]] && exit 0\nexit 9\n')
        self.add_command("proot", "exit 0\n")

        result = self.resolve("native")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.strip(), "native")

    def test_explicit_docker_selection_is_not_silently_replaced(self):
        self.add_command("docker", '[[ "$1" == info ]] && exit 1\nexit 9\n')
        self.add_command("proot", "exit 0\n")

        result = self.resolve("docker")

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.strip(), "docker")

    def test_auto_fails_before_execution_when_neither_backend_is_ready(self):
        self.native_roots.rmdir()

        result = self.resolve()

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Docker", result.stdout)
        self.assertIn("native", result.stdout)

    def test_run_dev_same_command_dispatches_native_when_docker_daemon_is_unreachable(self):
        target_root = self.native_roots / "bftpd/rootfs"
        run_script = target_root / "home/ubuntu/experiments/run"
        run_script.parent.mkdir(parents=True)
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        for fuzzer in ("aflnet", "chatafl", "loopfuzz"):
            binary = target_root / f"home/ubuntu/{fuzzer}/afl-fuzz"
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_text("fuzzer\n")
            binary.chmod(0o755)

        docker_calls = self.base / "docker-calls.log"
        self.add_command(
            "docker",
            f"printf '%s\\n' \"$*\" >> {docker_calls}\n"
            '[[ "$1" == info ]] && exit 1\nexit 91\n',
        )
        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /usr/bin/make clean '* ]]; then exit 0; fi\n"
            "if [[ $args == *' /usr/bin/make -j'* ]]; then\n"
            "  printf '#!/bin/bash\\nexit 0\\n' > \"$NATIVE_BUILD_DIR/afl-fuzz\"\n"
            "  chmod +x \"$NATIVE_BUILD_DIR/afl-fuzz\"\n"
            "  exit 0\n"
            "fi\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            "  mkdir -p \"$NATIVE_OUTPUT_PATH/queue\" \"$NATIVE_MONITOR_OUTDIR/queue\"\n"
            "  printf 'execs_done : 17\\npaths_total : 5\\n' > \"$NATIVE_OUTPUT_PATH/fuzzer_stats\"\n"
            "  cp \"$NATIVE_OUTPUT_PATH/fuzzer_stats\" \"$NATIVE_MONITOR_OUTDIR/fuzzer_stats\"\n"
            "  printf '1,17\\n' > \"$NATIVE_MONITOR_OUTDIR/plot_data\"\n"
            "  tar -czf \"$NATIVE_TRIAL_WORKDIR/$NATIVE_OUTDIR.tar.gz\" -C \"$(dirname \"$NATIVE_OUTPUT_PATH\")\" \"$NATIVE_OUTDIR\"\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)

        results = self.base / "results"
        env = os.environ.copy()
        env.pop("EXECUTION_BACKEND", None)
        env.update(
            {
                "PATH": f"{self.bin}:{env['PATH']}",
                "KEY": "test-key",
                "CHATAFL_LLM_BASE": "https://gateway.example/v1/chat/completions",
                "CHATAFL_LLM_TOTAL_CALL_CAP": "30",
                "NATIVE_IMAGE_ROOTS": str(self.native_roots),
                "NATIVE_BUILD_JOBS": "1",
                "RESULTS_ROOT": str(results),
                "TIMESTAMP": "auto-native",
            }
        )

        result = subprocess.run(
            [str(ROOT / "run_dev.sh"), "1", "1", "bftpd", "aflnet,chatafl,loopfuzz"],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=30, check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("[BACKEND] Selected execution backend: native", result.stdout)
        self.assertEqual(docker_calls.read_text().splitlines(), ["info"])
        run_dir = results / "results-bftpd_auto-native"
        statuses = sorted((run_dir / ".sample_status").glob("*.status"))
        self.assertEqual(len(statuses), 3)
        self.assertTrue(all("status=completed" in status.read_text() for status in statuses))


if __name__ == "__main__":
    unittest.main()
