import os
import csv
import hashlib
import re
import signal
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "benchmark/scripts/execution/profuzzbench_exec_all_native.sh"


class NativeBackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.pilot = self.base / "pilot"
        (self.pilot / "aflnet").mkdir(parents=True)
        (self.pilot / "in-ftp").mkdir()
        (self.pilot / "bftpd").write_text("placeholder target")
        (self.pilot / "bftpd.conf").write_text("PORT=2121\n")
        (self.pilot / "in-ftp/seed1.raw").write_bytes(b"USER test\r\n")
        (self.pilot / "aflnet/afl-fuzz").write_text("placeholder fuzzer")
        pilot_run = self.pilot / "run.sh"
        pilot_run.write_text(
            "#!/usr/bin/env bash\n"
            "set -eu\n"
            "mkdir -p out-ftp\n"
            "printf 'execs_done : 7\\npaths_total : 2\\n' > out-ftp/fuzzer_stats\n"
            "printf 'duration=%s\\n' \"$DURATION\" > logs/fuzzer.log\n"
            ""
        )
        pilot_run.chmod(0o755)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.unshare_args = self.base / "unshare-args.txt"
        fake_unshare = self.bin / "unshare"
        fake_unshare.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" >> \"$NATIVE_TEST_UNSHARE_ARGS\"\n"
            "shift\nexec \"$@\"\n"
        )
        fake_unshare.chmod(0o755)
        self.docker_marker = self.base / "docker-called"
        fake_docker = self.bin / "docker"
        fake_docker.write_text(
            f"#!/usr/bin/env bash\nprintf called > {self.docker_marker}\n"
        )
        fake_docker.chmod(0o755)
        self.results = self.base / "results"
        self.env = os.environ.copy()
        self.env.update(
            {
                "PATH": f"{self.bin}:{self.env['PATH']}",
                "NATIVE_PILOT_ROOT": str(self.pilot),
                "NATIVE_IMAGE_ROOTS": str(self.base / "native-images-default"),
                "NATIVE_UNSHARE_BIN": str(fake_unshare),
                "NATIVE_TEST_UNSHARE_ARGS": str(self.unshare_args),
                "RESULTS_ROOT": str(self.results),
                "TIMESTAMP": "test-run",
                "NUM_CONTAINERS": "1",
                "TIMEOUT": "2",
                "CHATAFL_LLM_TOTAL_CALL_CAP": "1",
            }
        )

    def run_command(self, command, env=None):
        return subprocess.run(
            command,
            cwd=ROOT,
            env=env or self.env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def test_native_adapter_collects_fuzzer_stats_and_logs(self):
        result = self.run_command([str(ADAPTER), "1", "2", "bftpd", "aflnet"])
        self.assertEqual(result.returncode, 0, result.stdout)
        stats = list(self.results.rglob("fuzzer_stats"))
        logs = list(self.results.rglob("fuzzer.log"))
        self.assertEqual(len(stats), 1)
        self.assertIn("execs_done : 7", stats[0].read_text())
        self.assertEqual(len(logs), 1)

        run_root = self.results / "results-bftpd_test-run"
        archive = run_root / "out-bftpd-aflnet_1.tar.gz"
        self.assertTrue(archive.is_file())
        with (run_root / ".result_manifest.tsv").open(newline="") as stream:
            manifest = next(csv.DictReader(stream, delimiter="\t"))
        self.assertEqual(manifest["fuzzer"], "aflnet")
        self.assertEqual(manifest["archive_name"], archive.name)
        status = dict(
            line.split("=", 1)
            for line in (run_root / ".sample_status" / f"{archive.name}.status")
            .read_text().splitlines()
        )
        self.assertEqual(status["status"], "completed")
        self.assertEqual(status["reason"], "completed")
        self.assertEqual(status["archive_present"], "true")
        self.assertEqual(status["coverage_replay"], "not_available_native")
        self.assertEqual(status["coverage_acceptance"], "not_available_native")
        self.assertEqual(status["archive_sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        summary = run_root / "run_summary.csv"
        self.assertTrue(summary.is_file())
        with summary.open(newline="") as stream:
            summary_row = next(csv.DictReader(stream))
        self.assertEqual(summary_row["status"], "completed")

    def test_native_matrix_relays_llm_and_chat_afl_settings_into_proot(self):
        image_roots = self.base / "native-images-relay"
        root = image_roots / "bftpd/rootfs"
        run_script = root / "home/ubuntu/experiments/run"
        run_script.parent.mkdir(parents=True)
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/aflnet/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("fuzzer\n")
        binary.chmod(0o755)

        captured_env = self.base / "native-proot-env.txt"
        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            f"  env | sort > {captured_env}\n"
            "  mkdir -p \"$NATIVE_OUTPUT_PATH/queue\" \"$NATIVE_MONITOR_OUTDIR/queue\"\n"
            "  printf 'execs_done : 17\\npaths_total : 5\\n' > \"$NATIVE_OUTPUT_PATH/fuzzer_stats\"\n"
            "  cp \"$NATIVE_OUTPUT_PATH/fuzzer_stats\" \"$NATIVE_MONITOR_OUTDIR/fuzzer_stats\"\n"
            "  printf '1,17\\n' > \"$NATIVE_MONITOR_OUTDIR/plot_data\"\n"
            "  tar -czf \"$NATIVE_TRIAL_WORKDIR/$NATIVE_OUTDIR.tar.gz\" -C \"$(dirname \"$NATIVE_OUTPUT_PATH\")\" \"$NATIVE_OUTDIR\"\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)

        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["TIMESTAMP"] = "llm-env-relay"
        env.update(
            {
                "KEY": "test-native-key",
                "CHATAFL_LLM_BASE": "https://gateway.example/v1/chat/completions",
                "OPENAI_BASE_URL": "https://old-gateway.example/v1/chat/completions",
                "CHATAFL_LLM_TIMEOUT_MS": "12345",
                "CHATAFL_MAX_TOKENS": "4096",
                "LLM_MODEL": "gpt-4o-mini",
                "CHATAFL_LLM_TOTAL_CALL_CAP": "30000",
                "CHATAFL_TEST_OPTION": "enabled",
            }
        )

        result = self.run_command([str(ADAPTER), "1", "1", "bftpd", "aflnet"], env)

        self.assertEqual(result.returncode, 0, result.stdout)
        passed = set(captured_env.read_text().splitlines())
        expected = {
            "KEY=test-native-key",
            "OPENAI_API_KEY=test-native-key",
            "CHATAFL_LLM_BASE=https://gateway.example/v1/chat/completions",
            "OPENAI_BASE_URL=https://gateway.example/v1/chat/completions",
            "CHATAFL_LLM_TIMEOUT_MS=12345",
            "CHATAFL_MAX_TOKENS=4096",
            "LLM_MODEL=gpt-4o-mini",
            "CHATAFL_LLM_TOTAL_CALL_CAP=30000",
            "CHATAFL_TEST_OPTION=enabled",
        }
        self.assertTrue(expected.issubset(passed), sorted(expected - passed))

    def test_native_adapter_archives_live_output_when_proot_exits_before_tar(self):
        image_roots = self.base / "native-images"
        root = image_roots / "lightftp/rootfs"
        experiments = root / "home/ubuntu/experiments"
        experiments.mkdir(parents=True)
        run_script = experiments / "run"
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/aflnet/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("fuzzer\n")
        binary.chmod(0o755)

        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            "  mkdir -p \"$NATIVE_MONITOR_OUTDIR/queue\"\n"
            "  printf 'execs_done : 11\\npaths_total : 3\\n' > \"$NATIVE_MONITOR_OUTDIR/fuzzer_stats\"\n"
            "  printf '1,11\\n' > \"$NATIVE_MONITOR_OUTDIR/plot_data\"\n"
            "  printf 'not a tar archive\\n' > \"$NATIVE_TRIAL_WORKDIR/$NATIVE_OUTDIR.tar.gz\"\n"
            "  exit 143\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["TIMESTAMP"] = "partial-proot-stop"
        result = self.run_command(
            [str(ADAPTER), "1", "1", "lightftp", "aflnet"], env
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)

        run_root = self.results / "results-lightftp_partial-proot-stop"
        archive = run_root / "out-lightftp-aflnet_1.tar.gz"
        self.assertTrue(archive.is_file(), result.stdout)
        self.assertTrue((run_root / f"{archive.name}.invalid").is_file())
        with tarfile.open(archive, "r:gz") as bundle:
            names = bundle.getnames()
        self.assertTrue(any(name.endswith("/fuzzer_stats") for name in names), names)
        self.assertIn("execs_done : 11", (run_root / "out-lightftp-aflnet_1/fuzzer_stats").read_text())
        status = dict(
            line.split("=", 1)
            for line in (run_root / ".sample_status" / f"{archive.name}.status")
            .read_text().splitlines()
        )
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["exit_code"], "143")
        self.assertEqual(status["fuzzer_stats_present"], "true")
        self.assertEqual(status["archive_present"], "true")
        self.assertEqual(status["collection_source"], "live_bind_mount")

    def test_native_adapter_collects_results_after_external_sigterm(self):
        image_roots = self.base / "native-images"
        root = image_roots / "lightftp/rootfs"
        experiments = root / "home/ubuntu/experiments"
        experiments.mkdir(parents=True)
        run_script = experiments / "run"
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/aflnet/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("fuzzer\n")
        binary.chmod(0o755)

        driver = self.base / "signal-driver.sh"
        driver.write_text(
            "#!/usr/bin/env bash\n"
            "set -m\n"
            "mkdir -p \"$NATIVE_MONITOR_OUTDIR/queue\"\n"
            "printf 'execs_done : 19\\npaths_total : 4\\n' > \"$NATIVE_MONITOR_OUTDIR/fuzzer_stats\"\n"
            "(trap '' TERM; while :; do sleep 0.1; done) &\n"
            "child=$!\n"
            "printf '%s\\n' \"$child\" > \"$NATIVE_TEST_CHILD_PID_FILE\"\n"
            "trap 'exit 0' TERM\n"
            "while :; do sleep 0.1; done\n"
        )
        driver.chmod(0o755)
        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            "  exec bash \"$NATIVE_TEST_DRIVER\"\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["TIMESTAMP"] = "external-sigterm"
        env["NATIVE_TEST_DRIVER"] = str(driver)
        child_pid_file = self.base / "trial-child.pid"
        env["NATIVE_TEST_CHILD_PID_FILE"] = str(child_pid_file)
        env["NATIVE_STOP_GRACE_SECONDS"] = "3"
        process = subprocess.Popen(
            [str(ADAPTER), "1", "30", "lightftp", "aflnet"],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not child_pid_file.exists():
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(child_pid_file.is_file(), "native trial did not reach the fake proot driver")
            child_pid = int(child_pid_file.read_text())
            child_pgid = subprocess.check_output(
                ["ps", "-o", "pgid=", "-p", str(child_pid)], text=True
            ).strip()
            child_sid = subprocess.check_output(
                ["ps", "-o", "sid=", "-p", str(child_pid)], text=True
            ).strip()
            self.assertNotEqual(child_pgid, child_sid, "fixture child must be outside the trial process group")
            process.send_signal(signal.SIGTERM)
            output, _ = process.communicate(timeout=12)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)
            raise

        run_root = self.results / "results-lightftp_external-sigterm"
        archive = run_root / "out-lightftp-aflnet_1.tar.gz"
        self.assertNotEqual(process.returncode, 0, output)
        self.assertTrue(archive.is_file(), output)
        with tarfile.open(archive, "r:gz") as bundle:
            self.assertTrue(any(name.endswith("/fuzzer_stats") for name in bundle.getnames()))
        status = dict(
            line.split("=", 1)
            for line in (run_root / ".sample_status" / f"{archive.name}.status")
            .read_text().splitlines()
        )
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["reason"], "stopped_by_term")
        self.assertEqual(status["exit_code"], "0")
        self.assertEqual(status["fuzzer_stats_present"], "true")
        self.assertEqual(status["archive_present"], "true")
        self.assertEqual(status["collection_source"], "live_bind_mount")
        self.assertEqual(status["stop_requested"], "true")
        self.assertEqual(status["stop_signal"], "TERM")
        summary = run_root / "run_summary.csv"
        self.assertTrue(summary.is_file(), output)
        with summary.open(newline="") as stream:
            summary_rows = list(csv.DictReader(stream))
        self.assertEqual(len(summary_rows), 1)
        self.assertEqual(summary_rows[0]["status"], "failed")
        for _ in range(20):
            try:
                child_state = Path(f"/proc/{child_pid}/stat").read_text().split()[2]
            except FileNotFoundError:
                break
            if child_state == "Z":
                break
            time.sleep(0.05)
        else:
            self.fail(f"native trial child {child_pid} survived adapter termination")

    def test_native_adapter_finishes_result_collection_when_term_arrives_during_archive(self):
        image_roots = self.base / "native-images"
        root = image_roots / "lightftp/rootfs"
        experiments = root / "home/ubuntu/experiments"
        experiments.mkdir(parents=True)
        run_script = experiments / "run"
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/aflnet/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("fuzzer\n")
        binary.chmod(0o755)

        driver = self.base / "archive-driver.sh"
        driver.write_text(
            "#!/usr/bin/env bash\n"
            "mkdir -p \"$NATIVE_MONITOR_OUTDIR/queue\"\n"
            "printf 'execs_done : 23\\npaths_total : 5\\n' > \"$NATIVE_MONITOR_OUTDIR/fuzzer_stats\"\n"
        )
        driver.chmod(0o755)
        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            "  exec bash \"$NATIVE_TEST_DRIVER\"\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)
        archive_started = self.base / "archive-started"
        archive_release = self.base / "archive-release"
        real_tar = shutil.which("tar")
        fake_tar = self.bin / "tar"
        fake_tar.write_text(
            "#!/usr/bin/env bash\n"
            "printf started > \"$NATIVE_TEST_TAR_STARTED\"\n"
            "while [[ ! -e \"$NATIVE_TEST_TAR_RELEASE\" ]]; do sleep 0.05; done\n"
            f"exec {real_tar} \"$@\"\n"
        )
        fake_tar.chmod(0o755)
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["TIMESTAMP"] = "archive-sigterm"
        env["NATIVE_TEST_DRIVER"] = str(driver)
        env["NATIVE_TEST_TAR_STARTED"] = str(archive_started)
        env["NATIVE_TEST_TAR_RELEASE"] = str(archive_release)
        process = subprocess.Popen(
            [str(ADAPTER), "1", "30", "lightftp", "aflnet"],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not archive_started.exists():
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(archive_started.is_file(), "native adapter did not start result archiving")
            process.send_signal(signal.SIGTERM)
            archive_release.touch()
            output, _ = process.communicate(timeout=12)
        except BaseException:
            archive_release.touch()
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)
            raise

        run_root = self.results / "results-lightftp_archive-sigterm"
        archive = run_root / "out-lightftp-aflnet_1.tar.gz"
        self.assertEqual(process.returncode, 143, output)
        self.assertTrue(archive.is_file(), output)
        with tarfile.open(archive, "r:gz") as bundle:
            self.assertTrue(any(name.endswith("/fuzzer_stats") for name in bundle.getnames()))
        status = dict(
            line.split("=", 1)
            for line in (run_root / ".sample_status" / f"{archive.name}.status")
            .read_text().splitlines()
        )
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["reason"], "stopped_by_term")
        self.assertEqual(status["fuzzer_stats_present"], "true")
        self.assertEqual(status["archive_present"], "true")
        self.assertEqual(status["stop_requested"], "true")
        self.assertTrue((run_root / "run_summary.csv").is_file())

    def test_native_adapter_does_not_start_trial_after_term_during_loopfuzz_build(self):
        image_roots = self.base / "native-images"
        root = image_roots / "lightftp/rootfs"
        experiments = root / "home/ubuntu/experiments"
        experiments.mkdir(parents=True)
        run_script = experiments / "run"
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/loopfuzz/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("placeholder\n")
        binary.chmod(0o755)

        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "args=\" $* \"\n"
            "if [[ $args == *' /usr/bin/make clean '* ]]; then\n"
            "  touch \"$NATIVE_TEST_BUILD_STARTED\"\n"
            "  sleep 2\n"
            "  exit 0\n"
            "fi\n"
            "if [[ $args == *' /usr/bin/make -j'* ]]; then\n"
            "  touch \"$NATIVE_BUILD_DIR/afl-fuzz\"\n"
            "  chmod +x \"$NATIVE_BUILD_DIR/afl-fuzz\"\n"
            "  exit 0\n"
            "fi\n"
            "if [[ $args == *' /bin/bash /home/ubuntu/experiments/run '* ]]; then\n"
            "  touch \"$NATIVE_TEST_RUN_STARTED\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        )
        fake_proot.chmod(0o755)
        loop_source = self.base / "loopfuzz-source"
        loop_source.mkdir()
        (loop_source / "Makefile").write_text("all:\n\ttrue\n")
        build_started = self.base / "loopfuzz-build-started"
        run_started = self.base / "trial-run-started"
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["NATIVE_LOOPFUZZ_SOURCE"] = str(loop_source)
        env["NATIVE_TEST_BUILD_STARTED"] = str(build_started)
        env["NATIVE_TEST_RUN_STARTED"] = str(run_started)
        env["TIMESTAMP"] = "build-sigterm"
        process = subprocess.Popen(
            [str(ADAPTER), "1", "30", "lightftp", "loopfuzz"],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not build_started.exists():
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(build_started.is_file(), "native LoopFuzz build did not start")
            process.send_signal(signal.SIGTERM)
            output, _ = process.communicate(timeout=12)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)
            raise

        run_root = self.results / "results-lightftp_build-sigterm"
        status_file = run_root / ".sample_status/out-lightftp-loopfuzz_1.tar.gz.status"
        self.assertEqual(process.returncode, 143, output)
        self.assertFalse(run_started.exists(), "trial started after TERM was received during build")
        status = dict(line.split("=", 1) for line in status_file.read_text().splitlines())
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["reason"], "stopped_by_term_before_trial")
        self.assertEqual(status["stop_requested"], "true")
        self.assertEqual(status["archive_present"], "false")
        self.assertTrue((run_root / "run_summary.csv").is_file())

    def test_native_trial_runs_in_own_process_group_for_signal_collection(self):
        source = (ROOT / "benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh").read_text()
        self.assertIn("setsid --wait", source)
        self.assertIn("trap 'native_trial_signal HUP'", source)
        self.assertIn("collection_source=live_bind_mount", source)
        self.assertIn("NATIVE_STOP_GRACE_SECONDS", source)
        self.assertIn('DURATION="$TIMEOUT_SECONDS"', source)
        self.assertNotIn("trial_deadline", source)
        self.assertIn("native_trial_signal_session TERM", source)
        self.assertIn("native_trial_session_alive", source)
        self.assertIn('CHATAFL_CAMPAIGN_STOP_MODE="${CHATAFL_CAMPAIGN_STOP_MODE:-}"', source)

    def test_forked_daapd_loopfuzz_stop_grace_covers_request_timeout(self):
        source = (ROOT / "benchmark/subjects/DAAP/forked-daapd/run.sh").read_text()
        match = re.search(
            r"(?ms)^loopfuzz_stop_grace_seconds\(\) \{.*?^\}", source
        )
        self.assertIsNotNone(match, "run.sh must define a request-aware stop grace")
        self.assertIn('timeout -k "${STOP_GRACE}s"', source)
        for timeout_ms, expected_seconds in ((360000, "420"), (900000, "960"), (0, "180")):
            env = os.environ.copy()
            env["CHATAFL_LLM_TIMEOUT_MS"] = str(timeout_ms)
            result = subprocess.run(
                ["bash", "-c", match.group(0) + "\nloopfuzz_stop_grace_seconds\n"],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(result.stdout.strip(), expected_seconds)

    def test_native_adapter_rejects_unsupported_pair_before_namespace(self):
        env = self.env.copy()
        env["PATH"] = "/usr/bin:/bin"
        result = self.run_command(
            [str(ADAPTER), "1", "2", "proftpd", "aflnet"], env=env
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("native image rootfs", result.stdout)

    def test_native_adapter_dispatches_four_fuzzers_across_other_eight_targets(self):
        targets = (
            "lightftp", "bftpd", "proftpd", "pure-ftpd", "exim", "live555",
            "kamailio", "forked-daapd", "lighttpd1",
        )
        fuzzers = ("aflnet", "chatafl", "loopfuzz", "stateafl")
        image_roots = self.base / "native-images"
        for target in targets:
            root = image_roots / target / "rootfs"
            (root / "home/ubuntu/experiments").mkdir(parents=True)
            run_script = root / "home/ubuntu/experiments/run"
            run_script.write_text("#!/bin/bash\nexit 0\n")
            run_script.chmod(0o755)
            if target in ("bftpd", "proftpd"):
                run_script.write_text("#!/bin/bash\ncov_script /tmp/out 21 ${SKIPCOUNT} /tmp/cov 1\nexit 0\n")
            (root / "home/ubuntu/experiments/basic.conf").write_text(
                'PORT="21"\nPort 21\nScoreboardFile /home/ubuntu/proftpd.scoreboard\nPidFile /home/ubuntu/proftpd.pid\nUser nobody\nGroup nogroup\n'
            )
            if target == "bftpd":
                (root / "home/ubuntu/experiments/bftpd-gcov").mkdir()
                (root / "home/ubuntu/experiments/bftpd-gcov/commands.c").write_text("/* fixture */\n")
            if target == "forked-daapd":
                (root / "etc").mkdir()
                (root / "etc/passwd").write_text("avahi:x:999:999::/run/avahi-daemon:/usr/sbin/nologin\n")
                (root / "etc/group").write_text("avahi:x:999:\n")
            loop_binary = root / "home/ubuntu/loopfuzz/afl-fuzz"
            loop_binary.parent.mkdir(parents=True)
            loop_binary.write_text("placeholder\n")
            loop_binary.chmod(0o755)
            for fuzzer in fuzzers:
                binary = root / f"home/ubuntu/{fuzzer}/afl-fuzz"
                if fuzzer == "stateafl":
                    state_root = image_roots / f"{target}-stateafl/rootfs"
                    experiments = state_root / "home/ubuntu/experiments"
                    experiments.mkdir(parents=True, exist_ok=True)
                    state_run = experiments / "run"
                    state_run.write_text("#!/bin/bash\nexit 0\n")
                    state_run.chmod(0o755)
                    if target in ("bftpd", "proftpd"):
                        state_run.write_text("#!/bin/bash\ncov_script /tmp/out 21 ${SKIPCOUNT} /tmp/cov 1\nexit 0\n")
                    (experiments / "basic.conf").write_text('PORT="21"\nPort 21\nScoreboardFile /home/ubuntu/proftpd.scoreboard\nPidFile /home/ubuntu/proftpd.pid\nUser nobody\nGroup nogroup\n')
                    if target == "forked-daapd":
                        (state_root / "etc").mkdir(parents=True, exist_ok=True)
                        (state_root / "etc/passwd").write_text("avahi:x:999:999::/run/avahi-daemon:/usr/sbin/nologin\n")
                        (state_root / "etc/group").write_text("avahi:x:999:\n")
                    for seed_dir in ("in-ftp-replay", "in-smtp-replay", "in-http-replay",
                                     "in-rtsp-replay", "in-sip-replay", "in-daap-single"):
                        (experiments / seed_dir).mkdir(exist_ok=True)
                    binary = state_root / "home/ubuntu/stateafl/afl-fuzz"
                if fuzzer == "loopfuzz":
                    continue
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_text("native-test-fuzzer\n")
                binary.chmod(0o755)

        fake_ip = self.bin / "ip"
        fake_ip.write_text("#!/usr/bin/env bash\nexit 0\n")
        fake_ip.chmod(0o755)
        bftpd_patch_marker = self.base / "bftpd-coverage-patch-called"
        fake_python = self.bin / "python3"
        fake_python.write_text(
            "#!/usr/bin/env bash\n"
            f"case \"$*\" in *install_bftpd_coverage_exit.py*) printf '%s\\n' \"$*\" >> {bftpd_patch_marker}; exit 0 ;; esac\n"
            f"exec {sys.executable} \"$@\"\n"
        )
        fake_python.chmod(0o755)
        fake_dbus = self.bin / "dbus-daemon"
        fake_dbus.write_text(
            "#!/usr/bin/env bash\n"
            "config=''\nfor arg in \"$@\"; do [[ $arg == --config-file=* ]] && config=${arg#--config-file=} ; done\n"
            "exec python3 -c 'import re,socket,sys,time; text=open(sys.argv[1]).read(); path=re.search(r\"unix:path=([^<]+)\",text).group(1); s=socket.socket(socket.AF_UNIX); s.bind(path); s.listen(); time.sleep(300)' \"$config\"\n"
        )
        fake_dbus.chmod(0o755)
        avahi_ready = self.base / "matrix-avahi-ready.txt"
        fake_dbus_send = self.bin / "dbus-send"
        fake_dbus_send.write_text(
            "#!/usr/bin/env bash\n"
            "socket=\"${DBUS_SYSTEM_BUS_ADDRESS#unix:path=}\"\n"
            "[[ \"$socket\" != \"$DBUS_SYSTEM_BUS_ADDRESS\" && -S \"$socket\" ]] || exit 1\n"
            f"daemon_pid=\"$(cat {avahi_ready})\"\n"
            "[[ \"$daemon_pid\" =~ ^[0-9]+$ ]] && kill -0 \"$daemon_pid\" 2>/dev/null || exit 1\n"
            "printf 'org.freedesktop.Avahi\\n'\n"
        )
        fake_dbus_send.chmod(0o755)
        fake_proot = self.bin / "proot"
        fake_proot.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\t' \"$NATIVE_TARGET\" \"$@\" >> \"$NATIVE_TEST_PROOT_ARGS\"\n"
            "printf '\\n' >> \"$NATIVE_TEST_PROOT_ARGS\"\n"
            "if [[ $NATIVE_TARGET == bftpd && \" $* \" == *\" /bin/bash /home/ubuntu/experiments/run \"* && \" $* \" != *\" -0 \"* ]]; then echo 'BFTPD trial requires fake-root proot for replay chroot' >&2; exit 96; fi\n"
            "if [[ $NATIVE_TARGET == proftpd && \" $* \" == *\" /bin/bash /home/ubuntu/experiments/run \"* && \" $* \" != *\":/etc/hosts\"* ]]; then echo 'ProFTPD trial requires hostname hosts bind' >&2; exit 97; fi\n"
            "if [[ $NATIVE_TARGET == proftpd && \" $* \" == *\" /bin/bash /home/ubuntu/experiments/run \"* ]]; then grep -Fq 'ScoreboardFile none' \"$NATIVE_TRIAL_WORKDIR/basic.conf\" || exit 98; grep -Fq 'PidFile /home/ubuntu/experiments/.native-proftpd.pid' \"$NATIVE_TRIAL_WORKDIR/basic.conf\" || exit 99; grep -Fq 'User ubuntu' \"$NATIVE_TRIAL_WORKDIR/basic.conf\" || exit 100; grep -Fq 'Group ubuntu' \"$NATIVE_TRIAL_WORKDIR/basic.conf\" || exit 101; fi\n"
            "if [[ \" $* \" == *\" /usr/sbin/avahi-daemon \"* ]]; then\n"
            "  [[ \" $* \" == *\" /usr/sbin/avahi-daemon --no-drop-root --no-chroot --debug \"* ]] || exit 102\n"
            "  [[ \"${DBUS_SYSTEM_BUS_ADDRESS:-}\" == unix:path=/run/dbus/system_bus_socket ]] || exit 103\n"
            f"  printf '%s\\n' \"$$\" > {avahi_ready}\n"
            "  exec sleep 300\n"
            "fi\n"
            "if [[ \" $* \" == *\" /usr/bin/make clean \"* ]]; then exit 0; fi\n"
            "if [[ \" $* \" == *\" /usr/bin/make -B -j2 \"* ]]; then touch \"$NATIVE_GCOV_BUILD_MARKER\"; exit 0; fi\n"
            "if [[ \" $* \" == *\" /usr/bin/make -j\"* ]]; then touch \"$NATIVE_BUILD_DIR/afl-fuzz\"; chmod +x \"$NATIVE_BUILD_DIR/afl-fuzz\"; exit 0; fi\n"
            "root=''\n"
            "while (($#)); do\n"
            "  if [[ $1 == -r ]]; then root=$2; shift 2; else shift; fi\n"
            "done\n"
            "exec bash \"$NATIVE_TEST_DRIVER\" \"$root\"\n"
        )
        fake_proot.chmod(0o755)
        test_driver = self.base / "fake-proot-driver.sh"
        test_driver.write_text(
            "#!/usr/bin/env bash\n"
            "out=\"$NATIVE_OUTPUT_PATH\"\n"
            "printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$NATIVE_TARGET\" \"$NATIVE_FUZZER\" "
            "\"${AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES:-}\" \"$PATH\" \"${ASAN_OPTIONS:-}\" "
            "\"${AFL_SKIP_CPUFREQ:-}\" \"${AFL_NO_AFFINITY:-}\" \"${COVERAGE_V4_MODULE:-}\" "
            "\"${COVERAGE_V4_REQUIRE_COORDINATES:-}\" \"$USER\" \"$HOME\" >> \"$NATIVE_TEST_ENV_LOG\"\n"
            "printf '%s\\t%s\\t%s\\t%s\\n' \"${CHATAFL_CAMPAIGN_STOP_MODE:-}\" \"${CHATAFL_CAMPAIGN_DURATION_SEC:-}\" \"${CHATAFL_CAMPAIGN_CALL_BUDGET:-}\" \"${CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC:-}\" >> \"$NATIVE_TEST_CAMPAIGN_ENV_LOG\"\n"
            "test -s \"$NATIVE_TRIAL_WORKDIR/coverage_v4/coverage_v4.py\" || exit 93\n"
            "if [[ $NATIVE_TARGET == bftpd || $NATIVE_TARGET == proftpd ]]; then "
            "grep -Fq ' 2121 ${SKIPCOUNT}' \"$NATIVE_TRIAL_WORKDIR/run\" || "
            "{ echo '[ERROR] coverage port mismatch' >&2; exit 92; }; fi\n"
            "if [[ $NATIVE_TARGET == forked-daapd ]]; then "
            "test -x \"$NATIVE_TRIAL_WORKDIR/native-bin/sudo\" || exit 94; "
            "\"$NATIVE_TRIAL_WORKDIR/native-bin/sudo\" bash -c 'exit 7'; "
            "test $? -eq 7 || exit 95; fi\n"
            "mkdir -p \"$out\"\n"
            "printf 'start_time : 1\\nexecs_done : 7\\npaths_total : 2\\n' > \"$out/fuzzer_stats\"\n"
            "printf 'coverage archive payload\\n' > \"$out/coverage-archive-marker\"\n"
            "mkdir -p \"$NATIVE_MONITOR_OUTDIR\"\n"
            "printf 'latest live payload\\n' > \"$NATIVE_MONITOR_OUTDIR/live-bind-marker\"\n"
            "printf '1,1\\n' > \"$out/plot_data\"\n"
            "mkdir -p \"$out/queue/.state/variable_behavior\"\n"
            "printf 'queue-entry\\n' > \"$out/queue/id:000000\"\n"
            "ln -s ../../id:000000 \"$out/queue/.state/variable_behavior/id:000000\"\n"
            "ln -s /etc/passwd \"$out/unsafe-link\"\n"
            "tar -czf \"$NATIVE_TRIAL_WORKDIR/$NATIVE_OUTDIR.tar.gz\" -C \"$(dirname \"$NATIVE_OUTPUT_PATH\")\" \"$NATIVE_OUTDIR\"\n"
            "if [[ ${NATIVE_TEST_DRIVER_EXIT:-0} == 2 && $NATIVE_FUZZER != loopfuzz ]]; then "
            "if [[ $NATIVE_TARGET == proftpd ]]; then "
            "echo 'coverage-v4: empty replay input(s): id:000000,orig:seed_1.raw' >&2; "
            "else echo 'coverage-v4: configured aflnet-replay lacks the LoopFuzz frame-ledger capability' >&2; fi; "
            "echo '[ERROR] coverage replay failed (exit 2)' >&2; exit 2; fi\n"
        )
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["NATIVE_STATEAFL_IMAGE_ROOTS"] = str(image_roots)
        env["NATIVE_LOOPFUZZ_SOURCE"] = str(self.base / "loopfuzz-source")
        Path(env["NATIVE_LOOPFUZZ_SOURCE"]).mkdir()
        (Path(env["NATIVE_LOOPFUZZ_SOURCE"]) / "Makefile").write_text("all:\n\ttrue\n")
        env["NATIVE_TEST_DRIVER"] = str(test_driver)
        env["NATIVE_TEST_ENV_LOG"] = str(self.base / "matrix-env.txt")
        env["NATIVE_TEST_CAMPAIGN_ENV_LOG"] = str(self.base / "matrix-campaign-env.txt")
        env["NATIVE_TEST_PROOT_ARGS"] = str(self.base / "matrix-proot-args.txt")
        env["NATIVE_TEST_AVAHI_READY"] = str(avahi_ready)
        env["NATIVE_GCOV_BUILD_MARKER"] = str(self.base / "bftpd-gcov-built-in-rootfs")
        env["NATIVE_TEST_DRIVER_EXIT"] = "2"
        env["CHATAFL_CAMPAIGN_STOP_MODE"] = "wallclock"
        env["CHATAFL_CAMPAIGN_DURATION_SEC"] = "900"
        env["CHATAFL_CAMPAIGN_CALL_BUDGET"] = "0"
        env["CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC"] = "360"
        env["TIMESTAMP"] = "matrix-test"
        result = self.run_command(
            [str(ADAPTER), "1", "1", "bftpd,all", "aflnet,all"], env=env
        )
        failure_logs = list(self.results.rglob("native-*.log"))
        detail = "\n".join(log.read_text(errors="replace") for log in failure_logs)
        self.assertEqual(result.returncode, 0, result.stdout + detail)
        manifests = list(self.results.glob("results-*matrix-test/.result_manifest.tsv"))
        self.assertEqual(len(manifests), len(targets))
        rows = []
        for manifest in manifests:
            with manifest.open(newline="") as stream:
                rows.extend(csv.DictReader(stream, delimiter="\t"))
        self.assertEqual(len(rows), len(targets) * len(fuzzers))
        self.assertTrue(bftpd_patch_marker.is_file(), "BFTPD coverage repair was not applied to the rootfs tree")
        self.assertIn("--no-build", bftpd_patch_marker.read_text(),
                      "BFTPD patcher must patch sources without compiling against host glibc")
        self.assertTrue(Path(env["NATIVE_GCOV_BUILD_MARKER"]).is_file(),
                        "BFTPD coverage binary must be rebuilt with the target rootfs toolchain")
        self.assertTrue(
            any(line.startswith("forked-daapd\t") and "-t 20000+" in line
                for line in Path(env["NATIVE_TEST_PROOT_ARGS"]).read_text().splitlines()),
            "native forked-daapd needs four times TEST_TIMEOUT for service startup",
        )
        if os.geteuid() != 0:
            self.assertTrue(
                any(line.startswith("-Ur ") and str(self.bin / "proot") in line
                    for line in self.unshare_args.read_text().splitlines()),
                "rootless native targets must run PRoot inside a root user namespace",
            )
        self.assertEqual({row["fuzzer"] for row in rows}, set(fuzzers))
        self.assertEqual(
            {row["image"].removesuffix(":native-rootfs") for row in rows}, set(targets)
        )
        for run_dir in self.results.glob("results-*matrix-test"):
            for outdir in run_dir.glob("out-*_[1-9]*"):
                if not outdir.is_dir():
                    continue
                self.assertFalse((outdir / "unsafe-link").is_symlink(),
                                 f"unsafe archive link was extracted: {outdir}")
                self.assertTrue((outdir / "queue/.state/variable_behavior/id:000000").is_symlink(),
                                f"internal AFL archive link was lost: {outdir}")
        runtime_env = [line.split("\t") for line in Path(env["NATIVE_TEST_ENV_LOG"]).read_text().splitlines()]
        self.assertEqual(len(runtime_env), len(targets) * len(fuzzers))
        campaign_env = [line.split("\t") for line in Path(env["NATIVE_TEST_CAMPAIGN_ENV_LOG"]).read_text().splitlines()]
        self.assertEqual(len(campaign_env), len(targets) * len(fuzzers))
        self.assertEqual(set(map(tuple, campaign_env)), {("wallclock", "900", "0", "360")})
        for target, fuzzer, core_pattern, path, asan_options, skip_cpufreq, no_affinity, coverage_module, require_coordinates, user, home in runtime_env:
            self.assertEqual(core_pattern, "1", f"{target}/{fuzzer} lost AFL core-pattern setting")
            self.assertIn("/home/ubuntu/experiments", path.split(":"), f"{target}/{fuzzer} lost WORKDIR from PATH")
            self.assertIn("/home/ubuntu/aflnet", path.split(":"), f"{target}/{fuzzer} lost AFLNET from PATH")
            if target == "exim":
                self.assertIn("/usr/exim/bin", path.split(":"), f"{target}/{fuzzer} lost image PATH")
            self.assertIn("abort_on_error=1", asan_options, f"{target}/{fuzzer} lost ASAN_OPTIONS")
            self.assertEqual(skip_cpufreq, "1", f"{target}/{fuzzer} lost AFL_SKIP_CPUFREQ")
            self.assertEqual(no_affinity, "1", f"{target}/{fuzzer} lost AFL_NO_AFFINITY")
            self.assertEqual(coverage_module, "/home/ubuntu/experiments/coverage_v4/coverage_v4.py",
                             f"{target}/{fuzzer} lost coverage_v4.py path")
            self.assertEqual(require_coordinates, "0",
                             f"{target}/{fuzzer} must use baseline-compatible coverage replay")
            expected_user = "root" if target == "exim" else "ubuntu"
            expected_home = "/root" if target == "exim" else "/home/ubuntu"
            self.assertEqual(user, expected_user, f"{target}/{fuzzer} lost image USER")
            self.assertEqual(home, expected_home, f"{target}/{fuzzer} lost image HOME")
        proot_args = [line.split("\t") for line in Path(env["NATIVE_TEST_PROOT_ARGS"]).read_text().splitlines()]
        for target, *args in proot_args:
            if target == "exim":
                self.assertIn("-0", args, f"{target} needs root emulation for its image setup")
            if target == "forked-daapd" and "/bin/bash" in args:
                self.assertIn("-i", args, "forked-daapd replay reset must see ubuntu identity")
        avahi_calls = [parts for parts in proot_args if "/usr/sbin/avahi-daemon" in parts]
        self.assertEqual(len(avahi_calls), len(fuzzers), "Avahi must start once per forked-daapd fuzzer")
        for _, *args in avahi_calls:
            args = [arg for arg in args if arg]
            self.assertIn("-0", args, "Avahi must run with proot fake-root privileges")
            self.assertIn("-r", args)
            rootfs = args[args.index("-r") + 1]
            self.assertRegex(rootfs, r"/forked-daapd(?:-stateafl)?/rootfs$")
            self.assertTrue(any(arg.endswith(":/run/dbus") for arg in args),
                            "Avahi must share the private D-Bus socket")
            self.assertTrue(any(arg.endswith(":/run/avahi-daemon") for arg in args),
                            "Avahi runtime files must use the private bind mount")
            self.assertTrue(any(arg.endswith(":/etc/passwd") for arg in args),
                            "Avahi's service account must be mapped for the trial")
            self.assertTrue(any(arg.endswith(":/etc/group") for arg in args),
                            "Avahi's service group must be mapped for the trial")
            self.assertEqual(args[-4:], [
                "/usr/sbin/avahi-daemon", "--no-drop-root", "--no-chroot", "--debug"
            ])
        avahi_pid = Path(env["NATIVE_TEST_AVAHI_READY"]).read_text().strip()
        self.assertRegex(avahi_pid, r"^[1-9][0-9]*$",
                         "the D-Bus probe must observe a live Avahi process for every fuzzer")
        statuses = list(self.results.glob("results-*matrix-test/.sample_status/*.status"))
        self.assertEqual(len(statuses), len(targets) * len(fuzzers))
        self.assertTrue(all("status=completed" in item.read_text() for item in statuses))
        for item in statuses:
            content = item.read_text()
            self.assertIn("collection_source=container_archive+live_bind_mount", content)
            self.assertIn("stop_requested=false", content)
            if "fuzzer=loopfuzz" in content:
                self.assertIn("reason=completed", content)
                self.assertIn("exit_code=0", content)
            else:
                self.assertIn("reason=completed_coverage_unavailable", content)
                self.assertIn("exit_code=2", content)
                self.assertIn("coverage_replay=unavailable_native", content)
        for outdir in self.results.glob("results-*matrix-test/out-*_[1-9]*"):
            if outdir.is_dir():
                self.assertEqual((outdir / "coverage-archive-marker").read_text(), "coverage archive payload\n")
                self.assertEqual((outdir / "live-bind-marker").read_text(), "latest live payload\n")

    def test_native_adapter_never_invokes_docker(self):
        result = self.run_command([str(ADAPTER), "1", "2", "bftpd", "aflnet"])
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.docker_marker.exists())

    def test_native_matrix_preflights_all_rootfs_before_starting_any_target(self):
        image_roots = self.base / "native-images"
        target = "lightftp"
        root = image_roots / target / "rootfs"
        (root / "home/ubuntu/experiments").mkdir(parents=True)
        run_script = root / "home/ubuntu/experiments/run"
        run_script.write_text("#!/bin/bash\nexit 0\n")
        run_script.chmod(0o755)
        binary = root / "home/ubuntu/aflnet/afl-fuzz"
        binary.parent.mkdir(parents=True)
        binary.write_text("fuzzer\n")
        binary.chmod(0o755)
        env = self.env.copy()
        env.pop("NATIVE_PILOT_ROOT", None)
        env["NATIVE_IMAGE_ROOTS"] = str(image_roots)
        env["TIMESTAMP"] = "preflight-test"
        fake_proot = self.bin / "proot"
        fake_proot.write_text("#!/usr/bin/env bash\nexit 0\n")
        fake_proot.chmod(0o755)
        result = self.run_command(
            [str(ADAPTER), "1", "1", "lightftp,bftpd", "aflnet"], env
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing target rootfs", result.stdout)
        self.assertFalse((self.results / "results-lightftp_preflight-test").exists())

    def test_standard_launcher_selects_native_adapter(self):
        env = self.env.copy()
        env["EXECUTION_BACKEND"] = "native"
        result = self.run_command(
            ["bash", "./run.sh", "1", "1", "bftpd", "aflnet"], env
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(list(self.results.rglob("fuzzer_stats")))

    def test_launcher_rejects_unknown_backend(self):
        env = self.env.copy()
        env["EXECUTION_BACKEND"] = "containerd"
        result = self.run_command(
            ["bash", "./run.sh", "1", "1", "bftpd", "aflnet"], env
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("must be auto, docker, or native", result.stdout)

    def test_dev_launcher_selects_native_adapter(self):
        env = self.env.copy()
        env["EXECUTION_BACKEND"] = "native"
        result = self.run_command(
            ["bash", "./run_dev.sh", "1", "1", "bftpd", "aflnet"], env
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(list(self.results.rglob("fuzzer_stats")))


if __name__ == "__main__":
    unittest.main()
