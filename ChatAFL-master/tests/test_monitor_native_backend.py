import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
MONITOR = ROOT / "monitor.sh"


class NativeMonitorBackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.run = self.root / "results-bftpd_test" / "native-aflnet"
        outdir = self.run / "out-ftp"
        outdir.mkdir(parents=True)
        (self.run / "run-metadata.txt").write_text(
            "backend=native\ntarget=bftpd\nfuzzer=aflnet\nreplicas=1\n"
        )
        (outdir / "fuzzer_stats").write_text(
            f"start_time : {int(time.time())}\nlast_update : {int(time.time())}\n"
            "bitmap_cvg : 12.5%\npaths_total : 19\n"
            "paths_favored : 3\nexecs_done : 1234\nexecs_per_sec : 20\n"
            "unique_crashes : 1\nunique_hangs : 0\ncycles_done : 2\n"
            "pending_total : 4\nstability : 99.0%\n"
        )
        (outdir / "plot_data").write_text(f"{int(time.time())},1,1,1,1\n")
        (outdir / "ipsm.dot").write_text('"a" [color=green];\n"a" -> "b";\n')

    def write_native_matrix_run(self, run_name, fuzzer, status, with_stats):
        run = self.root / f"results-bftpd_{run_name}"
        run.mkdir(parents=True)
        (run / "run-metadata.txt").write_text(
            "backend=native\ntarget=bftpd\nreplicas=1\ntimeout_seconds=60\n"
        )
        outname = f"out-bftpd-{fuzzer}_1"
        outdir = run / outname
        outdir.mkdir()
        (outdir / "run-metadata.txt").write_text(
            f"target=bftpd\nfuzzer={fuzzer}\nreplica=1\nbackend=native\n"
        )
        archive = f"{outname}.tar.gz"
        (run / ".result_manifest.tsv").write_text(
            "run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n"
            f"1\tnative:test:bftpd:{fuzzer}\ttest\tbftpd:native-rootfs\t{fuzzer}\t"
            f"out-bftpd-{fuzzer}\t{archive}\n"
        )
        status_dir = run / ".sample_status"
        status_dir.mkdir()
        (status_dir / f"{archive}.status").write_text(
            f"archive_name={archive}\nbackend=native\ntarget=bftpd\nfuzzer={fuzzer}\nstatus={status}\n"
        )
        if with_stats:
            (outdir / "fuzzer_stats").write_text(
                f"start_time : {int(time.time())}\nexecs_done : 123\npaths_total : 4\n"
            )
        return run, outdir

    def test_native_provider_uses_shared_table_and_csv(self):
        csv_dir = self.root / "monitor-output"
        env = os.environ.copy()
        env["NATIVE_MONITOR_ROOT"] = str(self.root)
        env["TERM"] = "xterm"
        result = subprocess.run(
            ["bash", str(MONITOR), "bftpd", "-1", "-o", str(csv_dir)],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("BFTPD", result.stdout)
        self.assertIn("AFLNET", result.stdout)
        self.assertIn("native", result.stdout)
        self.assertIn("1234", result.stdout)
        csv_path = next(csv_dir.glob("monitor_*.csv"))
        with csv_path.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "bftpd")
        self.assertEqual(rows[0]["fuzzer"], "AFLNET")
        self.assertEqual(rows[0]["container_id"], "native")
        self.assertEqual(rows[0]["execs_done"], "1234")

    def test_target_filter_excludes_other_native_runs(self):
        other = self.root / "results-exim_test" / "native-aflnet"
        other.mkdir(parents=True)
        (other / "run-metadata.txt").write_text("target=exim\nfuzzer=aflnet\n")
        (other / "out-ftp").mkdir()
        env = os.environ.copy()
        env["NATIVE_MONITOR_ROOT"] = str(self.root)
        result = subprocess.run(
            ["bash", str(MONITOR), "bftpd", "-1"], cwd=ROOT, env=env,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("BFTPD", result.stdout)
        self.assertNotIn("EXIM", result.stdout)

    def test_native_legacy_monitor_ignores_stale_fuzzer_stats(self):
        outdir = self.run / "out-ftp"
        (outdir / "fuzzer_stats").write_text(
            "start_time : 1\nlast_update : 1\nexecs_done : 1234\n"
        )
        env = os.environ.copy()
        env["NATIVE_MONITOR_ROOT"] = str(self.root)
        result = subprocess.run(
            ["bash", str(MONITOR), "bftpd", "-1"], cwd=ROOT, env=env,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("No fuzzing runs found", result.stdout)

    def test_directory_labels_cover_four_fuzzer_families_and_all_target_ids(self):
        targets = (
            "lightftp", "bftpd", "proftpd", "pure-ftpd", "exim", "live555",
            "kamailio", "forked-daapd", "lighttpd1", "mosquitto",
            "mosquitto-v2.0.18", "mosquitto-v2.1.2",
        )
        fuzzers = ("aflnet", "chatafl", "loopfuzz", "stateafl")
        script = (
            f"source {MONITOR!s}; "
            "for target in " + " ".join(targets) + "; do "
            "for fuzzer in " + " ".join(fuzzers) + "; do "
            "out=\"/tmp/out-${target}-${fuzzer}\"; "
            "printf '%s|%s|%s\\n' \"$target\" \"$fuzzer\" "
            "\"$(fuzzer_label \"$out\")\"; "
            "[[ \"$(target_label \"$out\")\" == \"$target\" ]] || exit 7; "
            "done; done"
        )
        result = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        rows = result.stdout.splitlines()
        self.assertEqual(len(rows), len(targets) * len(fuzzers))
        self.assertIn("bftpd|stateafl|STATEAFL", rows)
        self.assertIn("mosquitto-v2.1.2|aflnet|AFLNET", rows)

    def test_native_matrix_metadata_labels_replicated_output_directories(self):
        run = self.root / "results-lightftp_matrix"
        outdir = run / "out-lightftp-chatafl_cl1_1"
        outdir.mkdir(parents=True)
        (run / "run-metadata.txt").write_text("backend=native\ntarget=lightftp\n")
        (outdir / "run-metadata.txt").write_text("target=lightftp\nfuzzer=chatafl-cl1\n")
        script = (
            f"source {MONITOR!s}; "
            f"printf '%s|%s' \"$(target_label '{outdir}')\" \"$(fuzzer_label '{outdir}')\""
        )
        result = subprocess.run(
            ["bash", "-c", script], cwd=ROOT, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "lightftp|CHATAFL-CL1")

    def test_native_monitor_shows_starting_run_and_ignores_completed_run_without_docker(self):
        shutil.rmtree(self.root / "results-bftpd_test")
        self.write_native_matrix_run("starting", "chatafl", "running", with_stats=False)
        self.write_native_matrix_run("finished", "aflnet", "completed", with_stats=True)
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        fake_docker = fake_bin / "docker"
        fake_docker.write_text("#!/bin/bash\nexit 1\n")
        fake_docker.chmod(0o755)
        csv_dir = self.root / "monitor-output"
        env = os.environ.copy()
        env.update(
            {
                "NATIVE_MONITOR_ROOT": str(self.root),
                "PATH": f"{fake_bin}:{env['PATH']}",
                "TERM": "xterm",
            }
        )

        result = subprocess.run(
            ["bash", str(MONITOR), "bftpd", "-1", "-o", str(csv_dir)],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20, check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout)
        csv_path = next(csv_dir.glob("monitor_*.csv"))
        with csv_path.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["fuzzer"], "CHATAFL")
        self.assertEqual(rows[0]["execs_done"], "-")

    def test_docker_monitor_provider_still_uses_shared_table_and_csv(self):
        shutil.rmtree(self.root / "results-bftpd_test")
        container_root = self.root / "fake-container/home/ubuntu/experiments"
        outdir = container_root / "out-bftpd-aflnet"
        outdir.mkdir(parents=True)
        (outdir / "fuzzer_stats").write_text(
            f"start_time : {int(time.time())}\nbitmap_cvg : 8.0%\npaths_total : 9\n"
            "paths_favored : 2\nexecs_done : 456\nexecs_per_sec : 12\n"
            "unique_crashes : 0\nunique_hangs : 0\ncycles_done : 1\n"
            "pending_total : 2\nstability : 99.0%\n"
        )
        (outdir / "plot_data").write_text(f"{int(time.time())},1,1,1,1\n")
        (outdir / "ipsm.dot").write_text('"a" [color=green];\n"a" -> "b";\n')
        fake_bin = self.root / "docker-bin"
        fake_bin.mkdir()
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            "#!/bin/bash\n"
            "if [[ $1 == ps && $2 == -q ]]; then printf 'container-123\\n'; exit 0; fi\n"
            "if [[ $1 != exec ]]; then exit 2; fi\n"
            "shift 2\n"
            "if [[ $1 == bash && $2 == -c ]]; then\n"
            "  if [[ $3 == *'ls -d /home/ubuntu/experiments'* ]]; then\n"
            "    printf '%s\\n' \"$FAKE_DOCKER_OUTDIR\"\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ $1 == cat || $1 == tail || $1 == grep ]]; then\n"
            "  command=$1; shift; path=\"${@: -1}\"\n"
            "  rel=\"${path#/home/ubuntu/experiments/}\"\n"
            "  set -- \"${@:1:$#-1}\" \"$FAKE_DOCKER_ROOT/$rel\"\n"
            "  \"$command\" \"$@\"; exit $?\n"
            "fi\n"
            "exit 2\n"
        )
        fake_docker.chmod(0o755)
        csv_dir = self.root / "docker-monitor-output"
        env = os.environ.copy()
        env.update(
            {
                "NATIVE_MONITOR_ROOT": str(self.root / "no-native-runs"),
                "PATH": f"{fake_bin}:{env['PATH']}",
                "FAKE_DOCKER_OUTDIR": "/home/ubuntu/experiments/out-bftpd-aflnet",
                "FAKE_DOCKER_ROOT": str(container_root),
                "TERM": "xterm",
            }
        )

        result = subprocess.run(
            ["bash", str(MONITOR), "bftpd", "-1", "-o", str(csv_dir)],
            cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20, check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout)
        csv_path = next(csv_dir.glob("monitor_*.csv"))
        with csv_path.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "bftpd")
        self.assertEqual(rows[0]["fuzzer"], "AFLNET")
        self.assertEqual(rows[0]["container_id"], "docker")
        self.assertEqual(rows[0]["execs_done"], "456")


if __name__ == "__main__":
    unittest.main()
