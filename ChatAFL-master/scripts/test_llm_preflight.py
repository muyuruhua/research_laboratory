"""Exercise the real preflight client against localhost only."""

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest


CHECK_LLM = Path(__file__).with_name("check_llm.sh")


class LlmPreflightTests(unittest.TestCase):
    def test_capped_preflight_uses_an_isolated_pre_dispatch_ledger(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inherited = root / "campaign-reservations.jsonl"
            inherited.write_text("not a valid reservation\n")
            observed = []
            requests = []

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_POST(self):
                    payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    requests.append((self.path, payload))
                    ledgers = list(root.glob(
                        "loopfuzz-llm-preflight.*/llm-preflight.*/"
                        "llm-calls.jsonl.reservations.jsonl"))
                    observed.append([json.loads(line) for ledger in ledgers
                                     for line in ledger.read_text().splitlines()])
                    body = json.dumps({"model": "local-stub", "choices": [{
                        "message": {"content": "OK"}}], "usage": {
                            "prompt_tokens": 2, "completion_tokens": 1}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "TMPDIR": str(root), "KEY": "local-stub-only",
                       "LLM_MODEL": "local-stub", "CHATAFL_MAX_TOKENS": "16",
                       "CHATAFL_LLM_BASE": f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
                       "CHATAFL_LLM_TOTAL_CALL_CAP": "1",
                       "CHATAFL_LLM_RESERVATIONS_PATH": str(inherited),
                       "CHATAFL_LLM_PREFLIGHT_ATTEMPTS": "1",
                       "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
                result = subprocess.run(["bash", str(CHECK_LLM)], env=env,
                                        text=True, capture_output=True, timeout=30)
            finally:
                server.shutdown()
                server.server_close()
                worker.join()

            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("[LLM preflight] PASS", result.stdout)
            self.assertIn("[ChatAFL LLM preflight] PASS", result.stdout)
            self.assertEqual(len(requests), 2)
            for path, payload in requests:
                self.assertEqual(path, "/v1/chat/completions")
                self.assertEqual(payload["model"], "local-stub")
                self.assertEqual(payload["messages"][0]["content"], "Reply OK.")
            self.assertEqual(len(observed), 2)
            self.assertEqual(len(observed[0]), 1)
            self.assertEqual(observed[0][0]["reservation_id"], 1)
            self.assertEqual(observed[0][0]["status"], "reserved-before-dispatch")
            self.assertEqual(observed[1], [])
            self.assertEqual(inherited.read_text(), "not a valid reservation\n")
            self.assertFalse(list(root.glob("loopfuzz-llm-preflight.*")))

    def test_preflight_attempt_limit_rejects_unbounded_values(self):
        for attempts in ("0", "4", "100", "bad"):
            with self.subTest(attempts=attempts), tempfile.TemporaryDirectory() as temporary:
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "TMPDIR": temporary,
                       "CHATAFL_LLM_PREFLIGHT_ATTEMPTS": attempts}
                result = subprocess.run(["bash", str(CHECK_LLM)], env=env,
                                        text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("CHATAFL_LLM_PREFLIGHT_ATTEMPTS", result.stderr)
                self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_failed_preflight_sends_at_most_three_local_requests(self):
        observed = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                observed.append(1)
                body = b'{"error":{"message":"local test failure"}}'
                self.send_response(503)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as temporary:
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                       "TMPDIR": temporary, "KEY": "local-stub-only",
                       "CHATAFL_LLM_BASE": f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
                       "CHATAFL_LLM_TOTAL_CALL_CAP": "1",
                       "CHATAFL_LLM_PREFLIGHT_ATTEMPTS": "3",
                       "CHATAFL_LLM_PREFLIGHT_BACKOFF_SEC": "0",
                       "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
                result = subprocess.run(["bash", str(CHECK_LLM)], env=env,
                                        text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(len(observed), 3)
                self.assertFalse(list(Path(temporary).glob("loopfuzz-llm-preflight.*")))
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == "__main__":
    unittest.main()
