import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / 'recover_result_archives.sh'


class ScopedArchiveRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.results = self.root / 'results'
        self.results.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.docker_calls = self.root / 'docker-calls'
        docker = self.bin / 'docker'
        docker.write_text(
            '#!/usr/bin/env bash\n'
            'printf "%s\\n" "$*" >> "$DOCKER_CALLS"\n'
            'if [[ "$1" == inspect && "$2" == -f ]]; then echo false; exit 0; fi\n'
            'if [[ "$1" == inspect ]]; then\n'
            '  cid="$2"\n'
            '  printf "[{\\\"Id\\\":\\\"%s\\\",\\\"State\\\":{\\\"Running\\\":true,\\\"Status\\\":\\\"running\\\",\\\"ExitCode\\\":0,\\\"OOMKilled\\\":false,\\\"FinishedAt\\\":\\\"\\\"}}]\\n" "$cid"\n'
            '  exit 0\n'
            'fi\n'
            'exit 1\n')
        docker.chmod(0o755)

        (self.results / '.result_manifest.tsv').write_text(
            'run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n'
            '1\tcid-aflnet\tname-aflnet\tlightftp\taflnet\tout-lightftp-aflnet\tout-lightftp-aflnet_1.tar.gz\n'
            '1\tcid-loopfuzz\tname-loopfuzz\tlightftp\tloopfuzz\tout-lightftp-loopfuzz\tout-lightftp-loopfuzz_1.tar.gz\n')
        (self.results / '.sample_status').mkdir()
        (self.results / '.sample_status/out-lightftp-loopfuzz_1.tar.gz.status').write_text(
            'archive_name=out-lightftp-loopfuzz_1.tar.gz\nstatus=running\n')
        self._write_complete_archive(self.results / 'out-lightftp-aflnet_1.tar.gz')

    def _write_complete_archive(self, path):
        schema = 'loopfuzz-coverage-v4'
        terminal = dict(schema_version=schema, scope_sha256='a' * 64,
                        covered_branch_ids=[], covered_line_ids=[], n_replayed=1,
                        coverage_complete=True, acceptance='complete')
        scope = dict(schema_version=schema, scope_sha256='a' * 64)
        contents = {
            'out-lightftp-aflnet/fuzzer_stats': b'start_time: 1\n',
            'out-lightftp-aflnet/cov_over_time.csv': b'time,elapsed,lines\n',
            'out-lightftp-aflnet/cov_over_time.csv.v4/terminal.json':
                json.dumps(terminal).encode(),
            'out-lightftp-aflnet/cov_over_time.csv.v4/scope.json':
                json.dumps(scope).encode(),
        }
        with tarfile.open(path, 'w:gz') as archive:
            for name, payload in contents.items():
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))

    def test_worker_scoped_recovery_ignores_other_live_archives(self):
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                   DOCKER_CALLS=str(self.docker_calls))
        result = subprocess.run(
            ['bash', str(SCRIPT), str(self.results), '--archive',
             'out-lightftp-aflnet_1.tar.gz'],
            text=True, capture_output=True, env=env, check=False)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('scoped recovery', result.stdout)
        calls = self.docker_calls.read_text() if self.docker_calls.exists() else ''
        self.assertNotIn('cid-loopfuzz', calls)
        self.assertFalse((self.results / 'out-lightftp-loopfuzz_1.tar.gz').exists())

    def test_unknown_scoped_archive_is_rejected(self):
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                   DOCKER_CALLS=str(self.docker_calls))
        result = subprocess.run(
            ['bash', str(SCRIPT), str(self.results), '--archive',
             'out-not-in-manifest_1.tar.gz'],
            text=True, capture_output=True, env=env, check=False)

        self.assertEqual(result.returncode, 2)
        self.assertIn('not present in the result manifest', result.stderr)
        self.assertFalse(self.docker_calls.exists())

    def test_unscoped_recovery_still_reports_incomplete_archives(self):
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                   DOCKER_CALLS=str(self.docker_calls))
        result = subprocess.run(
            ['bash', str(SCRIPT), str(self.results)],
            text=True, capture_output=True, env=env, check=False)

        self.assertEqual(result.returncode, 1)
        self.assertIn('out-lightftp-loopfuzz_1.tar.gz', result.stderr)


if __name__ == '__main__':
    unittest.main()
