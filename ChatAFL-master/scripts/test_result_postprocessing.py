#!/usr/bin/env python3
"""Regression tests for result-directory summary and merge scripts."""

from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def archive(results: Path, run: int, runtime_min: int = 1500) -> str:
    name = f"out-bftpd-loopfuzz_{run}.tar.gz"
    payload = f"start_time : 1000\nlast_update : {1000 + runtime_min * 60}\n".encode()
    with tarfile.open(results / name, "w:gz") as tf:
        info = tarfile.TarInfo("run/fuzzer_stats")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    status_dir = results / ".sample_status"
    status_dir.mkdir(exist_ok=True)
    (status_dir / f"{name}.status").write_text(
        f"archive_name={name}\nstatus=completed\nreason=completed\nexit_code=0\n",
        encoding="utf-8",
    )
    return name


def manifest(results: Path, names: list[str]) -> None:
    with (results / ".result_manifest.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t")
        writer.writerow(["run", "archive_name", "container_id"])
        for name in names:
            writer.writerow([name.rsplit("_", 1)[1].split(".", 1)[0], name, "cid"])


def rows(path: Path, delimiter: str = ",") -> list[dict[str, str]]:
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream, delimiter=delimiter))


class ResultPostprocessingTest(unittest.TestCase):
    def test_summary_handles_spaces_dedup_filter_and_renumber(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            results = Path(temp) / "results copy with spaces"
            results.mkdir()
            first = archive(results, 1)
            duplicate = archive(results, 3)
            shutil.copyfile(results / first, results / duplicate)
            later = archive(results, 5)
            short = archive(results, 6, runtime_min=10)
            manifest(results, [first, duplicate, later, short])

            command = [str(ROOT / "run_summary.sh"), str(results), "1440"]
            subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(
                sorted(path.name for path in results.glob("out-*.tar.gz")),
                [first, "out-bftpd-loopfuzz_2.tar.gz"],
            )
            self.assertTrue((results / ".deduped" / duplicate).is_file())
            self.assertTrue((results / ".excluded" / short).is_file())
            self.assertIn(
                "archive_name=out-bftpd-loopfuzz_2.tar.gz",
                (results / ".sample_status" / "out-bftpd-loopfuzz_2.tar.gz.status").read_text(),
            )
            self.assertEqual(
                [(row["run"], row["archive_name"]) for row in rows(results / ".result_manifest.tsv", "\t")],
                [("1", first), ("2", "out-bftpd-loopfuzz_2.tar.gz")],
            )
            self.assertEqual(len(rows(results / "run_summary.csv")), 2)
            self.assertEqual(len(rows(results / "run_summary_excluded.csv")), 1)
            self.assertEqual(len(rows(results / ".dedup_map.tsv", "\t")), 1)

            subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(len(rows(results / ".dedup_map.tsv", "\t")), 1)
            self.assertFalse(list(results.glob(".run_summary_renames.*")))

    def test_auto_merge_preserves_sources_and_rewrites_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp) / "batch with spaces"
            parent.mkdir()
            main = parent / "results-bftpd_ablation_native512_timed-20261122T100000-100"
            source = parent / "results-bftpd_ablation_native512_timed-20261122T110000-101"
            main.mkdir()
            source.mkdir()
            name = archive(main, 1)
            archive(source, 1)
            manifest(main, [name])
            manifest(source, [name])
            command = [str(ROOT / "merge_tar.sh"), str(parent)]

            subprocess.run(command, env={**os.environ, "DRY_RUN": "1"}, check=True, capture_output=True, text=True)
            self.assertTrue(source.is_dir())
            self.assertEqual(len(list(main.glob("out-*.tar.gz"))), 1)

            subprocess.run(command, check=True, capture_output=True, text=True)
            renamed = "out-bftpd-loopfuzz_2.tar.gz"
            self.assertEqual(len(list(main.glob("out-*.tar.gz"))), 2)
            self.assertTrue((parent / ".merged_sources" / source.name / name).is_file())
            self.assertFalse(source.exists())
            self.assertIn(
                f"archive_name={renamed}",
                (main / ".sample_status" / f"{renamed}.status").read_text(),
            )
            self.assertEqual(
                [(row["run"], row["archive_name"]) for row in rows(main / ".result_manifest.tsv", "\t")],
                [("1", name), ("2", renamed)],
            )
            self.assertEqual([row["run"] for row in rows(main / "run_summary.csv")], ["1", "2"])

    def test_explicit_merge_dry_run_and_missing_destination_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            main = Path(temp) / "main dir"
            source = Path(temp) / "source dir"
            main.mkdir()
            source.mkdir()
            archive(main, 1)
            name = archive(source, 1)
            manifest(source, [name])
            command = [str(ROOT / "merge_tar.sh"), str(main), str(source)]

            subprocess.run(
                command, env={**os.environ, "DRY_RUN": "1"},
                check=True, capture_output=True, text=True,
            )
            self.assertFalse((main / ".result_manifest.tsv").exists())
            self.assertEqual(len(list(main.glob("out-*.tar.gz"))), 1)

            subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(len(list(main.glob("out-*.tar.gz"))), 2)
            self.assertEqual(
                [(row["run"], row["archive_name"]) for row in rows(main / ".result_manifest.tsv", "\t")],
                [("2", "out-bftpd-loopfuzz_2.tar.gz")],
            )
            self.assertTrue(source.is_dir())

    def test_auto_merge_rejects_unrecognized_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            (parent / "results-bftpd_unknown").mkdir()
            result = subprocess.run(
                [str(ROOT / "merge_tar.sh"), "--auto", str(parent)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no recognized results directories", result.stderr)


if __name__ == "__main__":
    unittest.main()
