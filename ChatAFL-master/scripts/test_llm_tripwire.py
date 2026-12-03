import io
import json
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess

try:
    from scripts import llm_tripwire
except ModuleNotFoundError:
    import llm_tripwire


def docker_archive(rows):
    payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        member = tarfile.TarInfo("llm-calls.jsonl")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    return output.getvalue()


class TripwireTests(unittest.TestCase):
    def test_counts_all_outbound_rows_even_when_sequence_restarts(self):
        rows = [
            {"seq": 1, "outbound_attempted": True, "prompt_tokens": 5,
             "completion_tokens": 3, "time_ms": 100},
            {"seq": 2, "outbound_attempted": False, "status": "cap-refused"},
            {"seq": 1, "outbound_attempted": True, "prompt_tokens": 7,
             "completion_tokens": 2, "time_ms": 200},
        ]
        self.assertEqual(llm_tripwire.parse_ledger(docker_archive_rows(rows)), (2, 17, 200))

    def test_paused_container_uses_docker_cp_and_missing_ledger_is_unknown(self):
        archive = docker_archive([{"outbound_attempted": True, "prompt_tokens": 1,
                                   "completion_tokens": 2}])
        commands = []

        def docker(*args):
            commands.append(args)
            if args[0] == "ps":
                return CompletedProcess(args, 0, b"q1a-run1\tUp 1 hour (Paused)\n"
                                           b"q1a-run2\tUp 1 hour (Paused)\n", b"")
            if args[1].startswith("q1a-run1:"):
                return CompletedProcess(args, 0, archive, b"")
            return CompletedProcess(args, 1, b"", b"no such file")

        report = llm_tripwire.sample(re.compile("q1a"), now=1000, docker=docker)
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["total_attempted"])
        self.assertEqual(report["known_attempted"], 1)
        self.assertIsNone(report["containers"][1]["attempted"])
        self.assertTrue(all(command[0] != "exec" for command in commands))

    def test_rate_state_preserves_missing_container_baseline(self):
        archive_one = docker_archive([{"outbound_attempted": True}])
        archive_two = docker_archive([{"outbound_attempted": True},
                                      {"outbound_attempted": True}])
        current = [archive_one]

        def docker(*args):
            if args[0] == "ps":
                return CompletedProcess(args, 0, b"q1a\tUp 2 hours (Paused)\n", b"")
            payload = current[0]
            return CompletedProcess(args, 0 if payload else 1, payload or b"", b"missing")

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state.json"
            first = llm_tripwire.sample(re.compile("q1a"), state, now=1000, docker=docker)
            self.assertEqual(first["status"], "baseline")
            current[0] = None
            missing = llm_tripwire.sample(re.compile("q1a"), state, now=1900, docker=docker)
            self.assertEqual(missing["status"], "unknown")
            self.assertEqual(json.loads(state.read_text())["containers"]["q1a"]["attempted"], 1)
            current[0] = archive_two
            recovered = llm_tripwire.sample(re.compile("q1a"), state, now=2800, docker=docker)
            self.assertEqual(recovered["containers"][0]["delta_calls"], 1)
            self.assertEqual(recovered["total_attempted"], 2)

    def test_invalid_json_is_unknown(self):
        with self.assertRaisesRegex(ValueError, "invalid ledger JSON"):
            llm_tripwire.parse_ledger(b'{"outbound_attempted": true}\n{broken}\n')


def docker_archive_rows(rows):
    with tarfile.open(fileobj=io.BytesIO(docker_archive(rows)), mode="r:") as archive:
        return archive.extractfile(archive.next()).read()


if __name__ == "__main__":
    unittest.main()
