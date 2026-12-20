import pathlib, subprocess, tempfile, unittest, struct
ROOT=pathlib.Path(__file__).resolve().parents[1]
class StateAFLSeedsTests(unittest.TestCase):
 def test_stage_http_preserves_requests_as_one_replay_message(self):
  with tempfile.TemporaryDirectory() as tmp:
   dest=pathlib.Path(tmp)
   result=subprocess.run(['python3',str(ROOT/'benchmark/scripts/execution/stage_native_subject.py'),'lighttpd1',str(dest)],capture_output=True,text=True)
   self.assertEqual(result.returncode,0,result.stderr)
   original=ROOT/'benchmark/subjects/HTTP/Lighttpd1/in-http'
   for seed in original.iterdir():
    if seed.is_file():
     data=(dest/'in-http-replay'/seed.name).read_bytes()
     self.assertEqual(struct.unpack('<I',data[:4])[0],len(seed.read_bytes()))
     self.assertEqual(data[4:],seed.read_bytes())
   self.assertEqual((dest/'run').read_bytes(),(ROOT/'benchmark/subjects/HTTP/Lighttpd1/run.sh').read_bytes())
