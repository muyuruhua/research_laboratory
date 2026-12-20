#!/usr/bin/env python3
"""Probe the remote Qwen3-4B with prompts built by the current ChatAFL C code."""

import json
from pathlib import Path
import re
import shlex
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BIN = Path('/tmp/chatafl_format_probe')
REMOTE = 'apulis-dev@fie-gpu2.must.edu.mo'

subprocess.run([
    'gcc', '-O0', '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
    '-I', str(ROOT / 'ChatAFL'), str(HERE / 'chatafl_format_harness.c'),
    str(ROOT / 'ChatAFL/chat-llm.c'), '-o', str(BIN),
    '-lcurl', '-ljson-c', '-lpcre2-8', '-lpthread',
], check=True)

prompts = []
for protocol in ('FTP', 'SMTP', 'RTSP'):
    raw = subprocess.check_output([BIN, protocol], text=True)
    prompts.append({'protocol': protocol, 'messages': json.loads(raw)})

remote_code = '''
import json, sys, urllib.request
prompts = json.load(sys.stdin)
rows = []
for item in prompts:
    body = json.dumps({'model': 'Qwen3-4B', 'messages': item['messages'],
                       'temperature': 0.5, 'max_tokens': 4096}).encode()
    request = urllib.request.Request('http://127.0.0.1:8000/v1/chat/completions',
        data=body, headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            payload = json.load(response)
        choice = payload['choices'][0]
        rows.append({'protocol': item['protocol'], 'model': payload.get('model'),
                     'finish_reason': choice.get('finish_reason'),
                     'answer': choice['message'].get('content', '')})
    except Exception as exc:
        rows.append({'protocol': item['protocol'], 'error': str(exc)})
json.dump(rows, sys.stdout)
'''
command = [
    'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-p', '32674', REMOTE,
    'python3 -c ' + shlex.quote(remote_code),
]
result = subprocess.run(command, input=json.dumps(prompts), text=True,
                        capture_output=True, check=True, timeout=390)
rows = json.loads(result.stdout)
for row in rows:
    answer = row.get('answer', '')
    arrays = []
    for match in re.finditer(r'\[[^\]]*\]', answer):
        try:
            value = json.loads(match.group())
            if isinstance(value, list):
                arrays.append(value)
        except json.JSONDecodeError:
            pass
    row['parsed_arrays'] = len(arrays)
(HERE / 'chatafl_prompt_probe_after_fix.json').write_text(
    json.dumps(rows, ensure_ascii=False, indent=2))
for row in rows:
    print(row['protocol'], row.get('finish_reason', row.get('error')),
          'arrays', row['parsed_arrays'])
