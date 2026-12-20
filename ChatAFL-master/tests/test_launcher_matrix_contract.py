import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUN_DEV = ROOT / "run_dev.sh"
RUN_ABLATION = ROOT / "run_ablation.sh"
MATRIX = ROOT / "benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh"
CONTRACT = ROOT / "benchmark/scripts/execution/matrix_contract.sh"


class LauncherMatrixContractTests(unittest.TestCase):
    def test_contract_exposes_complete_target_and_fuzzer_registrations(self):
        command = r'''
source "$1"
for target in "${STANDARD_TARGETS[@]}"; do
  for field in docker_protocol docker_options native_subject native_protocol native_port native_options native_workpath stateafl_options stateafl_inputs native_user native_home native_proot native_path_prefix native_patch native_input_profile stateafl_disable_tracer; do
    value="$(matrix_target_value "$target" "$field")" || exit 10
    [[ -n "$value" ]] || exit 11
  done
done
for fuzzer in "${STANDARD_FUZZERS[@]}"; do
  for field in output_suffix docker_name capability; do
    value="$(matrix_fuzzer_value "$fuzzer" "$field")" || exit 12
    [[ -n "$value" && "$value" != - ]] || exit 13
  done
done
[[ "$(matrix_target_value lightftp docker_protocol)" == FTP ]]
[[ "$(matrix_target_value pure-ftpd native_port)" == 2121 ]]
[[ "$(matrix_fuzzer_value loopfuzz output_suffix)" == loopfuzz ]]
'''
        result = subprocess.run(
            ["bash", "-c", command, "test", str(CONTRACT)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_registry_rejects_unknown_target_fields(self):
        command = 'source "$1"; matrix_target_value lightftp made_up_field'
        result = subprocess.run(
            ["bash", "-c", command, "test", str(CONTRACT)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_shared_selection_expansion_preserves_order_deduplicates_and_limits_all(self):
        command = r'''
source "$1"
EXPLICIT_NATIVE_TARGETS=(mosquitto)
TARGET_SELECTION=()
FUZZER_SELECTION=()
matrix_expand_selection targets "bftpd,all bftpd,mosquitto" STANDARD_TARGETS TARGET_SELECTION "${EXPLICIT_NATIVE_TARGETS[@]}"
[[ "${TARGET_SELECTION[*]}" == "bftpd lightftp proftpd pure-ftpd exim live555 kamailio forked-daapd lighttpd1 mosquitto" ]]
matrix_expand_selection fuzzers "loopfuzz all,aflnet" STANDARD_FUZZERS FUZZER_SELECTION
[[ "${FUZZER_SELECTION[*]}" == "loopfuzz aflnet chatafl stateafl" ]]
'''
        result = subprocess.run(
            ["bash", "-c", command, "test", str(CONTRACT)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_dev_dispatch_uses_registered_target_and_fuzzer_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            execution = root / "benchmark/scripts/execution"
            execution.mkdir(parents=True)
            for name in (
                "profuzzbench_exec_all_dev.sh", "matrix_contract.sh",
                "matrix_targets.tsv", "matrix_fuzzers.tsv",
            ):
                (execution / name).write_bytes(
                    (ROOT / "benchmark/scripts/execution" / name).read_bytes()
                )
            (execution / "recover_result_archives.sh").write_text("#!/bin/sh\nexit 0\n")
            (execution / "recover_result_archives.sh").chmod(0o755)
            fakebin = root / "bin"
            fakebin.mkdir()
            runner = fakebin / "profuzzbench_exec_common_dev.sh"
            runner.write_text(
                "#!/bin/sh\nprintf 'target=%s fuzzer=%s outdir=%s options=%s\\n' \"$1\" \"$4\" \"$5\" \"$6\"\n"
            )
            runner.chmod(0o755)
            docker = fakebin / "docker"
            docker.write_text("#!/bin/sh\nexit 0\n")
            docker.chmod(0o755)
            env = os.environ.copy()
            env.update(
                PATH=f"{fakebin}:{env['PATH']}", PFBENCH=str(root),
                NUM_CONTAINERS="1", TIMEOUT="1", TEST_TIMEOUT="1234",
                RESULTS_ROOT=str(root / "results"), TIMESTAMP="registry-test",
                USER=os.environ.get("USER", "tester"), CHATAFL_DISPATCH_DELAY="0",
            )
            result = subprocess.run(
                ["bash", str(execution / "profuzzbench_exec_all_dev.sh"), "pure-ftpd", "loopfuzz"],
                cwd=root, env=env, text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(
                "target=pure-ftpd fuzzer=loopfuzz outdir=out-pure-ftpd-loopfuzz",
                result.stdout,
            )
            self.assertIn("-P FTP -D 10000 -q 3 -s 3 -E -K -t 1234+", result.stdout)

            env["TIMESTAMP"] = "registry-all"
            result = subprocess.run(
                ["bash", str(execution / "profuzzbench_exec_all_dev.sh"), "all", "all"],
                cwd=root, env=env, text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for target in (
                "lightftp", "bftpd", "proftpd", "pure-ftpd", "exim", "live555",
                "kamailio", "forked-daapd", "lighttpd1",
            ):
                for fuzzer in ("aflnet", "chatafl", "loopfuzz", "stateafl"):
                    self.assertIn(f"target={target} fuzzer={fuzzer}", result.stdout)

            env["TIMESTAMP"] = "registry-mixed"
            result = subprocess.run(
                ["bash", str(execution / "profuzzbench_exec_all_dev.sh"), "all,pure-ftpd", "all,chatafl"],
                cwd=root, env=env, text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            dispatches = [line for line in result.stdout.splitlines() if line.startswith("target=")]
            self.assertEqual(len(dispatches), len(set(dispatches)))
            target_rows = [
                line.split("|")
                for line in (execution / "matrix_targets.tsv").read_text().splitlines()
                if line and not line.startswith("#")
            ]
            registered_fuzzers = [
                line.split("|", 1)[0]
                for line in (execution / "matrix_fuzzers.tsv").read_text().splitlines()
                if line and not line.startswith("#")
            ]
            expected_dispatches = len(target_rows) * len(registered_fuzzers)
            expected_dispatches -= sum(row[8] == "-" for row in target_rows)
            self.assertEqual(len(dispatches), expected_dispatches)
            self.assertEqual(
                sum("target=pure-ftpd " in line for line in dispatches),
                len({line.split("fuzzer=", 1)[1].split()[0] for line in dispatches}),
            )

    def test_dev_standard_dispatch_is_not_per_target_or_per_fuzzer(self):
        text = (ROOT / "benchmark/scripts/execution/profuzzbench_exec_all_dev.sh").read_text()
        self.assertNotIn('if [[ $TARGET == "lightftp" ]]', text)
        self.assertNotIn('if [[ $FUZZER == "aflnet" ]]', text)

    def test_contract_declares_original_nine_targets_and_four_fuzzers(self):
        text = CONTRACT.read_text()
        for target in (
            "lightftp", "bftpd", "proftpd", "pure-ftpd", "exim", "live555",
            "kamailio", "forked-daapd", "lighttpd1",
        ):
            self.assertIn(target, text)
        for fuzzer in ("aflnet", "chatafl", "loopfuzz", "stateafl"):
            self.assertIn(fuzzer, text)
        self.assertNotIn("mosquitto", text)

    def test_fuzzer_registry_has_no_unconsumed_native_alias_field(self):
        header = (ROOT / "benchmark/scripts/execution/matrix_fuzzers.tsv").read_text().splitlines()[0]
        self.assertEqual(header, "# name|output_suffix|docker_name|capability")
        self.assertNotIn("native_name", CONTRACT.read_text())

    def test_launchers_consume_the_shared_contract(self):
        self.assertIn("matrix_contract.sh", RUN_DEV.read_text())
        self.assertIn("matrix_contract.sh", MATRIX.read_text())

    def test_ablation_accepts_loopfuzz_case_insensitively_and_canonicalizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "run_dev.sh"
            fake.write_text("#!/bin/sh\nprintf 'fuzzer=%s\\n' \"$4\"\n")
            fake.chmod(0o755)
            # The dry-run path exits before invoking run_dev; use the script's
            # source contract to pin the canonicalized value instead.
            text = RUN_ABLATION.read_text()
            self.assertIn("loopfuzz|LoopFuzz", text)
            self.assertIn("ABLATION_FUZZER=\"${ABLATION_FUZZER:-loopfuzz}\"", text)

    def test_ablation_preserves_llm_low_speed_setting_for_each_arm(self):
        text = RUN_ABLATION.read_text()
        self.assertIn("CHATAFL_LLM_LOW_SPEED_TIME_SEC", text)
        self.assertIn("CHATAFL_LLM_TIMEOUT_MS", text)

    def test_stateafl_missing_image_is_fail_closed_for_all(self):
        text = (ROOT / "benchmark/scripts/execution/profuzzbench_exec_all_dev.sh").read_text()
        self.assertIn("stateafl_preflight", text)
        self.assertIn("missing StateAFL image", text)
        self.assertNotIn('[[ "$mode" == "explicit" ]] && exit 2', text)


if __name__ == "__main__":
    unittest.main()
