"""Focused tests for staged replay publication and retry behavior."""

import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import replay_awaiting_results as replay  # noqa: E402


class ReplayAwaitingResultsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.results = Path(self.temp.name)
        self.image = "forked-daapd"
        self.archive_name = "out-forked-daapd_1.tar.gz"
        self.outdir = "out-forked-daapd"
        self.raw_name = self.archive_name
        self.raw_path = self.results / self.raw_name
        with tarfile.open(self.raw_path, "w:gz") as archive:
            payload = b"fuzzer_exit_code=0\ncreated_at=test\n"
            member = tarfile.TarInfo(self.outdir + "/staged-result.meta")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        self.raw_hash = hashlib.sha256(self.raw_path.read_bytes()).hexdigest()
        self.raw_bytes = self.raw_path.read_bytes()

        manifest = self.results / ".result_manifest.tsv"
        manifest.write_text(
            "run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n"
            f"1\tcid\tname\tforked-daapd\tloopfuzz\t{self.outdir}\t{self.archive_name}\n",
            encoding="utf-8")
        self.status_path = self.results / ".sample_status" / (self.archive_name + ".status")
        self.status_path.parent.mkdir()
        self.write_status()
        self.formal_archive = self.results / "container-formal.tar.gz"
        self.make_formal_archive(self.formal_archive, complete=True, audit=b'{"valid":true}')

    def write_status(self, **overrides):
        values = {
            "archive_name": self.archive_name,
            "container_id": "cid",
            "status": "awaiting_replay",
            "reason": "snapshot_collected",
            "snapshot_archive": self.raw_name,
            "snapshot_sha256": self.raw_hash,
            "container_snapshot_sha256": self.raw_hash,
            "fuzzer_exit_code": "0",
            "oom_killed": "false",
            "skipcount": "100",
        }
        values.update(overrides)
        self.status_path.write_text(
            "".join(f"{key}={value}\n" for key, value in values.items()),
            encoding="utf-8")

    def make_formal_archive(self, path, complete, audit):
        schema = "loopfuzz-coverage-v5-sampled-checkpoints"
        terminal = {
            "schema_version": schema,
            "scope_sha256": "a" * 64,
            "covered_branch_ids": [],
            "covered_line_ids": [],
            "n_replayed": 1,
            "coverage_complete": complete,
            "acceptance": "complete" if complete else "incomplete",
        }
        scope = {"schema_version": schema, "scope_sha256": "a" * 64}
        members = {
            self.outdir + "/fuzzer_stats": b"execs_done : 1\n",
            self.outdir + "/cov_over_time.csv": b"Time,l_per,l_abs,b_per,b_abs\n0,0,10,0,4\n",
            self.outdir + "/cov_over_time.csv.v5/terminal.json": json.dumps(terminal).encode(),
            self.outdir + "/cov_over_time.csv.v5/scope.json": json.dumps(scope).encode(),
            self.outdir + "/coverage_audit.json": audit,
        }
        with tarfile.open(path, "w:gz") as archive:
            for name, payload in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))

    def row(self):
        return {
            "container_id": "cid",
            "image": self.image,
            "fuzzer": "loopfuzz",
            "outdir": self.outdir,
            "archive_name": self.archive_name,
        }

    def docker_mock(self, calls, formal=None):
        real_run = subprocess.run

        def run(command, *args, **kwargs):
            if command[0] != "docker":
                return real_run(command, *args, **kwargs)
            calls.append(command)
            if command[1] == "exec":
                self.assertEqual(command[2:], ["cid", "bash", "/tmp/finalize_staged_result.sh",
                                                self.outdir, "100", getattr(self, "container_hash", self.raw_hash),
                                                self.image])
                return subprocess.CompletedProcess(command, 0, "replay complete", "")
            if command[1] == "cp":
                shutil.copyfile(formal or self.formal_archive, command[2 + 1])
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[1] == "stop":
                return subprocess.CompletedProcess(command, 0, "cid", "")
            return subprocess.CompletedProcess(command, 0, "", "")

        return patch.object(replay.subprocess, "run", side_effect=run)

    def test_valid_archive_publishes_and_stops_without_removing_container(self):
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "completed")
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "completed")
        self.assertEqual(status["coverage_acceptance"], "complete")
        self.assertEqual(status["archive_files_complete"], "true")
        self.assertTrue((self.results / self.archive_name).is_file())
        self.assertTrue(self.raw_path.is_file())
        self.assertEqual([call[1] for call in calls], ["exec", "cp", "stop"])
        self.assertEqual(list((self.results / ".forensics").iterdir()), [])

    def test_container_snapshot_hash_can_differ_from_published_snapshot(self):
        self.container_hash = "b" * 64
        self.write_status(container_snapshot_sha256=self.container_hash)
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "completed")
        self.assertEqual([call[1] for call in calls], ["exec", "cp", "stop"])

    def test_stopped_container_restarts_for_replay_without_rerunning_fuzz(self):
        self.write_status(container_stopped="true")
        calls = []
        real_run = subprocess.run

        def run(command, *args, **kwargs):
            if command[0] != "docker":
                return real_run(command, *args, **kwargs)
            calls.append(command)
            if command[1] == "inspect":
                return subprocess.CompletedProcess(command, 0, "false\n", "")
            if command[1] == "cp" and command[2].endswith(".snapshot.ready"):
                Path(command[3]).write_text(f"snapshot_ready={self.outdir}\n")
            elif command[1] == "cp":
                shutil.copyfile(self.formal_archive, command[3])
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch.object(replay.subprocess, "run", side_effect=run):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "completed")
        self.assertEqual([call[1] for call in calls],
                         ["inspect", "cp", "start", "exec", "exec", "cp", "stop"])
        self.assertEqual(calls[4][3], "bash")

    def test_missing_replay_marker_never_starts_stopped_container(self):
        self.write_status(container_stopped="true")
        calls = []

        def run(command, *args, **kwargs):
            calls.append(command)
            if command[1] == "inspect":
                return subprocess.CompletedProcess(command, 0, "false\n", "")
            return subprocess.CompletedProcess(command, 1, "", "marker missing")

        with patch.object(replay.subprocess, "run", side_effect=run):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        self.assertNotIn("start", [call[1] for call in calls])
        self.assertIn("no valid replay marker",
                      replay.parse_kv_status(self.status_path)["replay_last_error"])

    def test_failed_replay_stops_new_container_and_preserves_snapshot(self):
        self.write_status(container_stopped="true")
        calls = []
        real_run = subprocess.run

        def run(command, *args, **kwargs):
            if command[0] != "docker":
                return real_run(command, *args, **kwargs)
            calls.append(command)
            if command[1] == "inspect":
                return subprocess.CompletedProcess(command, 0, "false\n", "")
            if command[1] == "cp" and command[2].endswith(".snapshot.ready"):
                Path(command[3]).write_text(f"snapshot_ready={self.outdir}\n")
            elif command[1] == "exec" and command[3] == "bash":
                return subprocess.CompletedProcess(command, 1, "", "coverage failed")
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch.object(replay.subprocess, "run", side_effect=run):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        self.assertEqual(calls[-1][1], "stop")
        self.assertEqual(self.raw_path.read_bytes(), self.raw_bytes)
        self.assertEqual(replay.parse_kv_status(self.status_path)["status"], "awaiting_replay")

    def test_status_write_failure_restores_snapshot_and_retry_metadata(self):
        calls = []
        real_write_status = replay.atomic_write_status
        attempts = 0

        def fail_first_write(path, values):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError("simulated status write failure")
            real_write_status(path, values)

        with self.docker_mock(calls), patch.object(
                replay, "atomic_write_status", side_effect=fail_first_write):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        self.assertEqual(self.raw_path.read_bytes(), self.raw_bytes)
        self.assertEqual(list((self.results / ".forensics").iterdir()), [])
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "awaiting_replay")
        self.assertEqual(status["snapshot_archive"], self.archive_name)
        self.assertEqual(status["snapshot_sha256"], self.raw_hash)
        self.assertIn("simulated status write failure", status["replay_last_error"])
        self.assertNotIn("stop", [call[1] for call in calls])

    def test_all_staged_targets_dispatch_to_finalizer(self):
        for image in sorted(replay.STAGED_TARGETS):
            with self.subTest(image=image):
                self.image = image
                self.raw_path.write_bytes(self.raw_bytes)
                self.write_status()
                calls = []
                with self.docker_mock(calls):
                    outcome = replay.run_sample(self.results, self.row(),
                                                "/tmp/finalize_staged_result.sh", False)
                self.assertEqual(outcome, "completed")
                self.assertEqual(calls[0][-1], image)

    def test_fuzzer_failure_keeps_sample_failed_after_successful_replay(self):
        # Keep the snapshot metadata consistent with the original failed exit.
        with tarfile.open(self.raw_path, "w:gz") as archive:
            payload = b"fuzzer_exit_code=137\ncreated_at=test\n"
            member = tarfile.TarInfo(self.outdir + "/staged-result.meta")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        self.raw_hash = hashlib.sha256(self.raw_path.read_bytes()).hexdigest()
        self.write_status(fuzzer_exit_code="137", snapshot_sha256=self.raw_hash)
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["reason"], "fuzzer_exit_code_137")
        self.assertTrue((self.results / self.archive_name).is_file())
        self.assertTrue(self.raw_path.is_file())
        self.assertNotIn("rm", [call[1] for call in calls])

    def test_oom_sample_is_not_marked_completed(self):
        self.write_status(oom_killed="true")
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["reason"], "oom_killed")

    def test_invalid_coverage_or_audit_keeps_raw_and_pending_status(self):
        invalid = self.results / "invalid.tar.gz"
        self.make_formal_archive(invalid, complete=False, audit=b"not json")
        calls = []
        with self.docker_mock(calls, formal=invalid):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "awaiting_replay")
        self.assertIn("coverage terminal acceptance is incomplete", status["replay_last_error"])
        self.assertEqual(self.raw_path.read_bytes(), self.raw_bytes)
        self.assertTrue(self.raw_path.is_file())
        self.assertNotIn("stop", [call[1] for call in calls])

    def test_invalid_audit_json_keeps_raw_and_pending_status(self):
        invalid = self.results / "invalid-audit.tar.gz"
        self.make_formal_archive(invalid, complete=True, audit=b"not json")
        calls = []
        with self.docker_mock(calls, formal=invalid):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "awaiting_replay")
        self.assertIn("coverage_audit.json", status["replay_last_error"])
        self.assertEqual(self.raw_path.read_bytes(), self.raw_bytes)
        self.assertTrue(self.raw_path.is_file())
        self.assertNotIn("stop", [call[1] for call in calls])

    def test_header_only_coverage_keeps_snapshot_pending(self):
        invalid = self.results / "header-only.tar.gz"
        self.make_formal_archive(invalid, complete=True, audit=b'{}')
        with tarfile.open(invalid, "r:gz") as archive:
            members = [(member, archive.extractfile(member).read()) for member in archive
                       if member.isfile()]
        with tarfile.open(invalid, "w:gz") as archive:
            for member, payload in members:
                if member.name.endswith("/cov_over_time.csv"):
                    payload = b"Time,l_per,l_abs,b_per,b_abs\n"
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        calls = []
        with self.docker_mock(calls, formal=invalid):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        self.assertEqual(self.raw_path.read_bytes(), self.raw_bytes)
        self.assertIn("no numeric l_abs/b_abs row",
                      replay.parse_kv_status(self.status_path)["replay_last_error"])
        self.assertNotIn("stop", [call[1] for call in calls])

    def test_raw_hash_mismatch_does_not_start_replay(self):
        self.raw_path.write_bytes(self.raw_path.read_bytes() + b"tampered")
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)

        self.assertEqual(outcome, "failed")
        self.assertEqual([call[1] for call in calls], [])
        status = replay.parse_kv_status(self.status_path)
        self.assertEqual(status["status"], "awaiting_replay")
        self.assertIn("SHA256", status["replay_last_error"])
        self.assertTrue(self.raw_path.is_file())

    def test_existing_legacy_snapshot_can_still_replay(self):
        legacy_name = "out-forked-daapd_1.raw.tar"
        legacy_path = self.results / legacy_name
        with tarfile.open(legacy_path, "w:") as archive:
            payload = b"fuzzer_exit_code=0\ncreated_at=test\n"
            member = tarfile.TarInfo(self.outdir + "/staged-result.meta")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        legacy_hash = hashlib.sha256(legacy_path.read_bytes()).hexdigest()
        values = replay.parse_kv_status(self.status_path)
        values.pop("snapshot_archive")
        values.pop("snapshot_sha256")
        values.pop("container_snapshot_sha256")
        values["raw_archive"] = legacy_name
        values["raw_sha256"] = legacy_hash
        replay.atomic_write_status(self.status_path, values)
        self.raw_hash = legacy_hash
        calls = []
        with self.docker_mock(calls):
            outcome = replay.run_sample(self.results, self.row(),
                                        "/tmp/finalize_staged_result.sh", False)
        self.assertEqual(outcome, "completed")

    def test_pending_archive_can_generate_summary_with_pending_status(self):
        self.assertTrue(replay.generate_run_summary(self.results, [self.row()]))
        summary = (self.results / "run_summary.csv").read_text()
        self.assertIn("awaiting_replay", summary)

    def test_run_summary_tracks_pending_then_formal_archive(self):
        row = self.row()
        self.assertTrue(replay.generate_run_summary(self.results, [row]))
        self.assertIn("awaiting_replay", (self.results / "run_summary.csv").read_text())

        shutil.copyfile(self.formal_archive, self.results / self.archive_name)
        self.write_status(status="completed", archive_files_complete="true",
                          coverage_acceptance="complete", timeout_min="1500")
        self.assertTrue(replay.generate_run_summary(self.results, [row]))
        summary = self.results / "run_summary.csv"
        self.assertTrue(summary.is_file())
        self.assertGreater(summary.stat().st_size, 0)
        self.assertNotIn("awaiting_replay", summary.read_text())
        self.assertIn(",10,4,", summary.read_text())


if __name__ == "__main__":
    unittest.main()
