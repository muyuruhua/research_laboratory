import os
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
COMMON_SCRIPT = SCRIPT_DIR / 'profuzzbench_exec_common_dev.sh'
ALL_SCRIPT = SCRIPT_DIR / 'profuzzbench_exec_all_dev.sh'
DAAP_SCRIPT = SCRIPT_DIR / '../../subjects/DAAP/forked-daapd/run.sh'
RUN_SCRIPTS = [
    SCRIPT_DIR / '../../subjects/FTP/BFTPD/run.sh',
    SCRIPT_DIR / '../../subjects/FTP/ProFTPD/run.sh',
    SCRIPT_DIR / '../../subjects/FTP/LightFTP/run.sh',
    DAAP_SCRIPT,
]


def extract_function(script_path, function_name):
    lines = script_path.read_text().splitlines()
    start = lines.index(f'{function_name}() {{')
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == '}')
    return '\n'.join(lines[start:end + 1]) + '\n'


class ExecutionFailurePropagationTests(unittest.TestCase):
    def run_bash(self, body):
        return subprocess.run(['bash', '-c', body], text=True, capture_output=True)

    def common_harness(self, root, helper, manifest=True):
        result_dir = root / 'results'
        result_dir.mkdir(exist_ok=True)
        manifest_path = result_dir / '.result_manifest.tsv'
        if manifest:
            manifest_path.touch()
        else:
            manifest_path.unlink(missing_ok=True)
        return '\n'.join([
            'set -u',
            f'SCRIPT_DIR={str(SCRIPT_DIR)!r}',
            f'SAVETO={str(result_dir)!r}',
            f'RESULT_MANIFEST={str(manifest_path)!r}',
            f'RECOVERY_HELPER={str(helper)!r}',
            'LOG_TAG=test',
            'RUN_COMPLETED=0',
            'DELETE=',
            'COLLECTION_DONE=0',
            'COLLECTION_COMPLETE=0',
            'COLLECTION_STATUS=0',
            'archive_names=(out-test_1.tar.gz)',
            'fix_result_permissions() { :; }',
            extract_function(COMMON_SCRIPT, 'collect_results_with_recovery'),
        ])

    def test_common_recovery_failure_survives_repeated_collection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = root / 'recover.sh'
            helper.write_text('exit 23\n')
            body = self.common_harness(root, helper) + '\n'.join([
                'for expected in 23 23; do',
                '  if collect_results_with_recovery; then exit 90; else actual=$?; fi',
                '  [[ "$actual" -eq "$expected" ]] || exit 91',
                'done',
                '[[ "$COLLECTION_STATUS" -eq 23 ]]',
            ])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_common_success_is_cached_and_marks_collection_complete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = root / 'recover.sh'
            helper.write_text('exit 0\n')
            body = self.common_harness(root, helper) + '\n'.join([
                'collect_results_with_recovery || exit 93',
                'collect_results_with_recovery || exit 94',
                '[[ "$COLLECTION_COMPLETE" -eq 1 && "$COLLECTION_STATUS" -eq 0 ]]',
            ])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_common_final_exit_code_includes_recovery_failure(self):
        script = COMMON_SCRIPT.read_text()
        final_status = script.split('RUN_EXIT_STATUS=0\n', 1)[1].split('trap - EXIT INT TERM', 1)[0]
        for collection_status, expected in ((0, 0), (7, 1)):
            with self.subTest(collection_status=collection_status):
                body = '\n'.join([
                    f'COLLECTION_STATUS={collection_status}',
                    'archive_names=()',
                    'read_sample_status_value() { return 0; }',
                    'RUN_EXIT_STATUS=0',
                    final_status,
                    'exit "$RUN_EXIT_STATUS"',
                ])
                result = self.run_bash(body)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_common_missing_manifest_or_helper_is_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            missing_helper = root / 'missing.sh'
            for helper, manifest in ((missing_helper, True), (root / 'recover.sh', False)):
                with self.subTest(helper=helper.name, manifest=manifest):
                    body = self.common_harness(root, helper, manifest)
                    body += '\nif collect_results_with_recovery; then exit 92; else [[ $? -eq 1 ]]; fi'
                    result = self.run_bash(body)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_common_rejects_invalid_call_cap_before_launch(self):
        with tempfile.TemporaryDirectory() as temp:
            result_dir = Path(temp) / 'results'
            args = ['bash', str(COMMON_SCRIPT), 'forked-daapd', '1',
                    str(result_dir), 'loopfuzz', 'out', '-P HTTP', '60', '1']
            for cap in ('', '0', '-1', 'one', '1.5'):
                with self.subTest(cap=cap):
                    env = dict(os.environ, CHATAFL_LLM_TOTAL_CALL_CAP=cap)
                    result = subprocess.run(args, env=env, text=True,
                                            capture_output=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('CHATAFL_LLM_TOTAL_CALL_CAP must be a positive integer',
                                  result.stderr)
                    self.assertFalse(result_dir.exists())

    def test_common_rejects_missing_live_call_cap_before_preflight(self):
        with tempfile.TemporaryDirectory() as temp:
            result_dir = Path(temp) / 'results'
            args = ['bash', str(COMMON_SCRIPT), 'forked-daapd', '1',
                    str(result_dir), 'loopfuzz', 'out', '-P HTTP', '60', '1']
            env = dict(os.environ)
            env.pop('CHATAFL_LLM_TOTAL_CALL_CAP', None)
            env.pop('CHATAFL_MOCK_LLM', None)
            env.pop('CHATAFL_NO_LLM', None)
            result = subprocess.run(args, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('requires CHATAFL_LLM_TOTAL_CALL_CAP before LLM preflight',
                          result.stderr)
            self.assertFalse(result_dir.exists())

    def test_common_rejects_skipped_live_daap_rebuild(self):
        with tempfile.TemporaryDirectory() as temp:
            result_dir = Path(temp) / 'results'
            args = ['bash', str(COMMON_SCRIPT), 'forked-daapd', '1',
                    str(result_dir), 'loopfuzz', 'out', '-P HTTP', '60', '1']
            env = dict(os.environ, CHATAFL_LLM_TOTAL_CALL_CAP='100',
                       SKIP_LOOPFUZZ_REBUILD='1')
            result = subprocess.run(args, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('SKIP_LOOPFUZZ_REBUILD=1', result.stderr)
            self.assertFalse(result_dir.exists())

    def test_common_forwards_valid_call_cap(self):
        forwarding = next(line for line in COMMON_SCRIPT.read_text().splitlines()
                          if 'TOKEN_FLAGS+=" -e CHATAFL_LLM_TOTAL_CALL_CAP=' in line)
        body = '\n'.join(['TOKEN_FLAGS=""', 'CHATAFL_LLM_TOTAL_CALL_CAP=100',
                          forwarding, '[[ "$TOKEN_FLAGS" == " -e CHATAFL_LLM_TOTAL_CALL_CAP=100" ]]'])
        self.assertEqual(self.run_bash(body).returncode, 0)

    def test_all_dev_final_recovery_failure_and_missing_helper_set_exec_fail(self):
        function = extract_function(ALL_SCRIPT, 'run_final_recovery_pass')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result_dir = root / 'results-sample_test-run'
            result_dir.mkdir()
            fail_helper = root / 'recover-fail.sh'
            fail_helper.write_text('exit 17\n')
            ok_helper = root / 'recover-ok.sh'
            ok_helper.write_text('exit 0\n')
            for helper, expected in ((ok_helper, 0), (fail_helper, 1), (root / 'missing.sh', 1)):
                with self.subTest(helper=helper.name):
                    body = '\n'.join([
                        f'RESULTS_ROOT={str(root)!r}',
                        f'PFBENCH={str(SCRIPT_DIR.parents[1])!r}',
                        "TIMESTAMP='test-run'",
                        f'RECOVERY_HELPER={str(helper)!r}',
                        'EXEC_FAIL=0',
                        'fix_result_permissions() { :; }',
                        function,
                        'run_final_recovery_pass',
                        f'[[ "$EXEC_FAIL" -eq {expected} ]]',
                    ])
                    result = self.run_bash(body)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_all_dev_waits_for_fast_failed_jobs_by_saved_pid(self):
        text = ALL_SCRIPT.read_text()
        wait_block = text.split("EXEC_FAIL=0\n", 1)[1].split(
            "RECOVERY_HELPER=", 1)[0]
        launch_lines = [line for line in text.splitlines()
                        if 'EXEC_PIDS+=("$!")' in line]
        self.assertTrue(launch_lines)
        self.assertTrue(all('EXEC_PIDS+=("$!")' in line for line in launch_lines))
        body = '\n'.join([
            'EXEC_PIDS=()',
            'false & EXEC_PIDS+=("$!")',
            'sleep 0.05',
            'EXEC_FAIL=0',
            wait_block,
            '[[ "$EXEC_FAIL" -eq 1 ]]',
        ])
        result = self.run_bash(body)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_daap_replay_and_terminal_validation_require_successful_cd(self):
        text = DAAP_SCRIPT.read_text()
        section = text.split('#Step-2. Collect code coverage over time', 1)[1].split('#Step-3.', 1)[0]
        self.assertIn('if cd "$WORKDIR"; then', section)
        success_branch, failure_branch = section.split('\n  else\n', 1)
        self.assertIn('cov_script ', success_branch)
        self.assertIn('validate_loopfuzz_terminal ', success_branch)
        self.assertNotIn('cov_script ', failure_branch)
        self.assertNotIn('validate_loopfuzz_terminal ', failure_branch)

    def test_daap_loopfuzz_retry_stops_integrity_and_timeout_exits(self):
        function = extract_function(DAAP_SCRIPT, 'loopfuzz_retry_delay')
        for status in (0, 70, 137, 143):
            with self.subTest(status=status):
                result = self.run_bash(
                    f'{function}\nloopfuzz_retry_delay {status} 0')
                self.assertEqual(result.returncode, 1, result.stderr)
                if status == 70:
                    self.assertIn('scheduler integrity failed', result.stderr)

    def test_daap_loopfuzz_retry_is_bounded_with_backoff(self):
        function = extract_function(DAAP_SCRIPT, 'loopfuzz_retry_delay')
        body = '\n'.join([
            function,
            'for restart in 0 1 2; do',
            '  loopfuzz_retry_delay 1 "$restart" || exit 90',
            '  [[ "$LOOPFUZZ_RETRY_DELAY" -eq "$((2 << restart))" ]] || exit 91',
            'done',
            'if loopfuzz_retry_delay 1 3; then exit 92; fi',
            '[[ "$LOOPFUZZ_RETRY_DELAY" -eq 8 ]]',
        ])
        result = self.run_bash(body)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('retry limit (3) reached', result.stderr)

    def test_daap_restart_loop_limits_only_loopfuzz(self):
        text = DAAP_SCRIPT.read_text()
        loopfuzz_branch = text.split(
            '  else\n    # forked-daapd loopfuzz:', 1)[1].split(
                '\n\n  #Step-2. Collect code coverage over time', 1)[0]
        block = '    # forked-daapd loopfuzz:' + loopfuzz_branch.rsplit(
            '\n  fi', 1)[0]
        lines = block.splitlines()
        calls = [i for i, line in enumerate(lines)
                 if line.lstrip().startswith('timeout -k ')
                 and '--preserve-status' in line]
        self.assertEqual(len(calls), 1)
        lines[calls[0]] = '      fake_fuzzer "$SEED_ARG"'
        block = '\n'.join(lines)
        helpers = ''.join(extract_function(DAAP_SCRIPT, name) for name in (
            'loopfuzz_retry_delay', 'loopfuzz_has_resume_seed',
            'loopfuzz_seed_dir_has_file', 'loopfuzz_prepare_retry'))

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            queue = root / 'out' / 'queue'
            queue.mkdir(parents=True)
            (queue / 'id:000000,orig:seed').write_bytes(b'seed')
            for fuzzer, statuses, expected_calls, expected_status in (
                ('loopfuzz', [70, 0], 1, 70),
                ('loopfuzz', [1, 1, 1, 1, 0], 4, 1),
                ('chatafl', [1, 1, 1, 1, 0], 5, 0),
            ):
                with self.subTest(fuzzer=fuzzer, statuses=statuses):
                    body = '\n'.join([
                        'set -u',
                        helpers,
                        f'WORKDIR={str(root)!r}',
                        'OUTDIR=out',
                        f'INPUTS={str(root / "inputs")!r}',
                        'TIMEOUT=100',
                        f'FUZZER={fuzzer}',
                        'RESET_ARGS=()',
                        'CALLS=0',
                        'STUB_STATUS=(' + ' '.join(map(str, statuses)) + ')',
                        'date() { printf "100\\n"; }',
                        'sleep() { :; }',
                        'pkill() { :; }',
                        'fake_fuzzer() { local i=$CALLS; CALLS=$((CALLS + 1)); return "${STUB_STATUS[$i]}"; }',
                        block,
                        f'[[ "$CALLS" -eq {expected_calls} && "$STATUS" -eq {expected_status} ]]',
                    ])
                    result = self.run_bash(body)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_daap_resume_requires_a_real_seed_file(self):
        helper = extract_function(DAAP_SCRIPT, 'loopfuzz_has_resume_seed')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'queue' / '.state'
            state.mkdir(parents=True)
            check = f'{helper}\nloopfuzz_has_resume_seed {str(root)!r}'
            self.assertEqual(self.run_bash(check).returncode, 1)

            queue_seed = root / 'queue' / 'id:000000,orig:seed'
            queue_seed.write_bytes(b'')
            self.assertEqual(self.run_bash(check).returncode, 1)
            queue_seed.write_bytes(b'seed')
            self.assertEqual(self.run_bash(check).returncode, 0)
            queue_seed.unlink()

            backup = root / '_resume'
            backup.mkdir()
            (backup / 'id:000000,orig:seed').write_bytes(b'seed')
            self.assertEqual(self.run_bash(check).returncode, 0)

            (backup / 'id:000000,orig:seed').unlink()
            (backup / '.state').mkdir()
            queue_seed.write_bytes(b'seed')
            self.assertEqual(self.run_bash(check).returncode, 1)

    def test_daap_retry_preserves_seedless_resume_and_uses_queue(self):
        helpers = ''.join(extract_function(DAAP_SCRIPT, name) for name in (
            'loopfuzz_has_resume_seed', 'loopfuzz_seed_dir_has_file',
            'loopfuzz_prepare_retry'))
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / 'out'
            queue = out / 'queue'
            queue.mkdir(parents=True)
            seed = queue / 'id:000000,orig:seed'
            seed.write_bytes(b'seed')
            stale_state = out / '_resume' / '.state'
            stale_state.mkdir(parents=True)
            (stale_state / 'marker').write_text('preserve me')
            body = '\n'.join([helpers, 'INPUTS=/unused',
                              f'loopfuzz_prepare_retry {str(out)!r}',
                              '[[ "$LOOPFUZZ_SEED_ARG" == "-i-" ]]'])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(seed.is_file())
            self.assertFalse((out / '_resume').exists())
            backups = list(Path(temp).glob('out.stale-resume.*/_resume/.state/marker'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), 'preserve me')

    def test_daap_retry_preserves_output_without_any_seed(self):
        helpers = ''.join(extract_function(DAAP_SCRIPT, name) for name in (
            'loopfuzz_has_resume_seed', 'loopfuzz_seed_dir_has_file',
            'loopfuzz_prepare_retry'))
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / 'out'
            state = out / 'queue' / '.state'
            state.mkdir(parents=True)
            (state / 'marker').write_text('preserve me')
            body = '\n'.join([helpers, 'INPUTS=/original-seeds',
                              f'loopfuzz_prepare_retry {str(out)!r}',
                              '[[ "$LOOPFUZZ_SEED_ARG" == "-i /original-seeds" ]]'])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(out.exists())
            backups = list(Path(temp).glob('out.unresumable.*/output/queue/.state/marker'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), 'preserve me')

    def test_daap_retry_preserves_symlink_resume(self):
        helpers = ''.join(extract_function(DAAP_SCRIPT, name) for name in (
            'loopfuzz_has_resume_seed', 'loopfuzz_seed_dir_has_file',
            'loopfuzz_prepare_retry'))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / 'out'
            queue = out / 'queue'
            queue.mkdir(parents=True)
            (queue / 'id:000000,orig:seed').write_bytes(b'seed')
            linked = root / 'linked-resume'
            linked.mkdir()
            (linked / 'id:000000,orig:seed').write_bytes(b'old seed')
            (out / '_resume').symlink_to(linked, target_is_directory=True)
            body = '\n'.join([helpers, 'INPUTS=/unused',
                              f'loopfuzz_prepare_retry {str(out)!r}',
                              '[[ "$LOOPFUZZ_SEED_ARG" == "-i-" ]]'])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((out / '_resume').exists())
            backups = list(root.glob('out.stale-resume.*/_resume'))
            self.assertEqual(len(backups), 1)
            self.assertTrue(backups[0].is_symlink())
            self.assertTrue((linked / 'id:000000,orig:seed').is_file())

    def test_daap_retry_backups_enter_result_archive(self):
        helper = extract_function(DAAP_SCRIPT, 'loopfuzz_attach_retry_backups')
        script = DAAP_SCRIPT.read_text()
        archive_step = script.split('#Step-3. Save the result', 1)[1]
        self.assertLess(archive_step.index('loopfuzz_attach_retry_backups'),
                        archive_step.index('tar -zcvf'))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / 'out'
            out.mkdir()
            for name, contents in (('out.stale-resume.abc123', 'resume'),
                                   ('out.unresumable.def456', 'output')):
                backup = root / name
                backup.mkdir()
                (backup / 'marker').write_text(contents)
            archive = root / 'result.tar.gz'
            body = '\n'.join([helper,
                              f'loopfuzz_attach_retry_backups {str(out)!r}',
                              f'tar -czf {str(archive)!r} -C {str(root)!r} out'])
            result = self.run_bash(body)
            self.assertEqual(result.returncode, 0, result.stderr)
            with tarfile.open(archive) as tar:
                for name, contents in (('out.stale-resume.abc123', 'resume'),
                                       ('out.unresumable.def456', 'output')):
                    member = tar.extractfile(f'out/retry_backups/{name}/marker')
                    self.assertIsNotNone(member)
                    self.assertEqual(member.read().decode(), contents)

    def test_daap_retry_backup_symlink_blocks_archive(self):
        helper = extract_function(DAAP_SCRIPT, 'loopfuzz_attach_retry_backups')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / 'out'
            out.mkdir()
            backup = root / 'out.stale-resume.abc123'
            backup.mkdir()
            (backup / '_resume').symlink_to(root, target_is_directory=True)
            result = self.run_bash(helper + f'\nloopfuzz_attach_retry_backups {str(out)!r}')
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(backup.exists())

    def test_daap_live_loopfuzz_requires_positive_call_cap(self):
        helper = extract_function(DAAP_SCRIPT, 'validate_loopfuzz_llm_cap')
        cases = [
            ('loopfuzz', {}, 2),
            ('loopfuzz', {'CHATAFL_LLM_TOTAL_CALL_CAP': ''}, 2),
            ('loopfuzz', {'CHATAFL_LLM_TOTAL_CALL_CAP': '0'}, 2),
            ('loopfuzz', {'CHATAFL_LLM_TOTAL_CALL_CAP': '100'}, 0),
            ('loopfuzz', {'CHATAFL_MOCK_LLM': '1'}, 0),
            ('loopfuzz', {'CHATAFL_NO_LLM': '1'}, 0),
            ('loopfuzz', {'CHATAFL_NO_LLM': '1', 'CHATAFL_LLM_TOTAL_CALL_CAP': ''}, 2),
            ('aflnet', {}, 0),
        ]
        for fuzzer, values, expected in cases:
            with self.subTest(fuzzer=fuzzer, values=values):
                env = os.environ.copy()
                for key in ('CHATAFL_LLM_TOTAL_CALL_CAP', 'CHATAFL_MOCK_LLM', 'CHATAFL_NO_LLM'):
                    env.pop(key, None)
                env.update(values)
                result = subprocess.run(['bash', '-c',
                                         f'FUZZER={fuzzer}\n{helper}\nvalidate_loopfuzz_llm_cap'],
                                        env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_all_loopfuzz_subjects_accept_one_complete_v4_or_v5_terminal(self):
        for script in RUN_SCRIPTS:
            function = extract_function(script, 'validate_loopfuzz_terminal')
            with self.subTest(script=script):
                for version in (4, 5):
                    with tempfile.TemporaryDirectory() as temp:
                        root = Path(temp)
                        terminal_dir = root / f'cov_over_time.csv.v{version}'
                        terminal_dir.mkdir()
                        schema = ('loopfuzz-coverage-v5-sampled-checkpoints'
                                  if version == 5 else 'loopfuzz-coverage-v4')
                        terminal = terminal_dir / 'terminal.json'
                        terminal.write_text(
                            f'{{"schema_version":"{schema}",'
                            '"coverage_complete":true,"acceptance":"complete"}')
                        result = self.run_bash(
                            f'FUZZER=loopfuzz\n{function}\n'
                            f'validate_loopfuzz_terminal {str(root)!r}')
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_terminal_validator_rejects_duplicates_incomplete_and_wrong_schema(self):
        for script in RUN_SCRIPTS:
            function = extract_function(script, 'validate_loopfuzz_terminal')
            with self.subTest(script=script):
                for terminals in (
                    {},
                    {'v4': ('loopfuzz-coverage-v4', False, 'incomplete')},
                    {'v5': ('loopfuzz-coverage-v4', True, 'complete')},
                    {
                        'v4': ('loopfuzz-coverage-v4', True, 'complete'),
                        'v5': ('loopfuzz-coverage-v5-sampled-checkpoints', True, 'complete'),
                    },
                ):
                    with tempfile.TemporaryDirectory() as temp:
                        root = Path(temp)
                        for version, (schema, complete, acceptance) in terminals.items():
                            terminal_dir = root / f'cov_over_time.csv.{version}'
                            terminal_dir.mkdir()
                            (terminal_dir / 'terminal.json').write_text(
                                f'{{"schema_version":"{schema}",'
                                f'"coverage_complete":{str(complete).lower()},'
                                f'"acceptance":"{acceptance}"}}')
                        result = self.run_bash(
                            f'FUZZER=loopfuzz\n{function}\n'
                            f'validate_loopfuzz_terminal {str(root)!r}')
                        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
