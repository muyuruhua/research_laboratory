#!/usr/bin/env python3
"""Audit the archived gateway responses and admitted enrichment seeds."""

import collections
import glob
import json
from pathlib import Path
import re
import tarfile


SOURCE = Path('/home/ckt/Documents/000_2026_test_dev/Key_Experiment/ablation_20261125')
OUT = Path(__file__).resolve().parent
TARGETS = ('bftpd', 'exim', 'live555')


def grammar_arrays(text):
    arrays = []
    bad = 0
    pos = 0
    while (start := text.find('[', pos)) >= 0:
        end = text.find(']', start)
        if end < 0:
            break
        try:
            value = json.loads(text[start:end + 1])
            if isinstance(value, list):
                arrays.append(value)
        except json.JSONDecodeError:
            bad += 1
        pos = end + 1
    return arrays, bad


def seed_metrics(data, target):
    lines = data.split(b'\r\n')
    record = {
        'size': len(data),
        'starts_fence': data.lstrip().startswith(b'```'),
        'contains_fence': b'```' in data,
        'contains_literal_crlf': b'\\r\\n' in data,
        'contains_unresolved_placeholder': b'{{' in data or b'<<<' in data or b'<<VALUE>>' in data,
    }
    if target == 'exim':
        record.update(
            has_data=any(line.strip().upper() == b'DATA' for line in lines),
            has_bdat=any(line.upper().startswith(b'BDAT ') for line in lines),
            exact_dot=any(line == b'.' for line in lines),
            spaced_dot=any(re.fullmatch(rb'\.[ \t]+', line) for line in lines),
            mail_lines=[line.decode('latin1') for line in lines if line.upper().startswith(b'MAIL FROM:')][:3],
            rcpt_lines=[line.decode('latin1') for line in lines if line.upper().startswith(b'RCPT TO:')][:3],
        )
    elif target == 'live555':
        parts = data.split(b'\r\n\r\n')
        chunks = parts[:-1] + ([parts[-1]] if parts[-1] else [])
        record.update(
            regions=len(chunks),
            blank_regions=sum(not part.strip() for part in chunks),
            request_lines=[line.decode('latin1') for line in lines if b'RTSP/1.0' in line][:20],
        )
    elif target == 'bftpd':
        record.update(
            first_commands=[line.decode('latin1') for line in lines[:5]],
            login_pair=[line.decode('latin1') for line in lines[:2]],
            internal_blank=b'\r\n\r\n' in data.rstrip(b'\r\n'),
        )
    return record


def summarize_archive(path, target, run):
    prefix = f'out-{target}-loopfuzz/'
    responses = {}
    requests = {}
    calls = []
    grammar_outputs = []
    seeds = {}
    replay_paths = []
    pattern_count = 0
    config = None
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            name = member.name
            if not member.isfile() or not name.startswith(prefix):
                continue
            if name == prefix + 'run-config.jsonl':
                config = json.loads(archive.extractfile(member).read().splitlines()[0])
            elif name == prefix + 'llm-calls.jsonl':
                calls = [json.loads(line) for line in archive.extractfile(member).read().splitlines()]
            elif name.startswith(prefix + 'llm-archive/') and name.endswith('.resp'):
                request_id = Path(name).stem
                try:
                    payload = json.load(archive.extractfile(member))
                    choice = payload.get('choices', [{}])[0]
                    responses[request_id] = {
                        'content': choice.get('message', {}).get('content') or '',
                        'finish_reason': choice.get('finish_reason'),
                        'served_model': payload.get('model'),
                    }
                except (json.JSONDecodeError, IndexError, AttributeError):
                    pass
            elif name.startswith(prefix + 'llm-archive/') and name.endswith('.req'):
                request_id = Path(name).stem
                try:
                    payload = json.load(archive.extractfile(member))
                    requests[request_id] = {
                        'model': payload.get('model'),
                        'max_tokens': payload.get('max_tokens'),
                        'temperature': payload.get('temperature'),
                        'messages': payload.get('messages', []),
                    }
                except (json.JSONDecodeError, AttributeError):
                    pass
            elif name.startswith(prefix + 'protocol-grammars/llm-grammar-output-'):
                grammar_outputs.append(archive.extractfile(member).read().decode('utf-8', 'replace'))
            elif name.startswith(prefix + 'protocol-grammars/pattern-'):
                pattern_count += 1
            elif name.startswith(prefix + 'queue/id:') and ',orig:enriched_' in name:
                seeds[name[len(prefix):]] = seed_metrics(archive.extractfile(member).read(), target)
            elif name.startswith(prefix + 'replayable-new-ipsm-paths/') and ',orig:enriched_' in name:
                replay_paths.append(name[len(prefix):])
    by_channel = collections.defaultdict(list)
    examples = []
    for call in calls:
        request_id = call.get('request_id')
        response = responses.get(request_id, {})
        content = response.get('content', '')
        channel = call.get('channel', 'unknown')
        if call.get('status') != 'ok':
            continue
        record = {
            'request_id': request_id,
            'channel': channel,
            'finish_reason': response.get('finish_reason'),
            'content': content,
            'has_fence': '```' in content,
            'literal_crlf': '\\r\\n' in content,
            'spaced_dot': bool(re.search(r'^\.[ \t]+\r?$', content, re.M)),
            'exact_dot': bool(re.search(r'^\.\r?$', content, re.M)),
        }
        if channel == 'grammar':
            arrays, bad = grammar_arrays(content)
            record.update(arrays=len(arrays), bad_bracket_spans=bad)
        by_channel[channel].append(record)
    grammar_array_counts = []
    for output in grammar_outputs:
        arrays, bad = grammar_arrays(output)
        grammar_array_counts.append({
            'arrays': len(arrays),
            'unique_arrays': len({json.dumps(x) for x in arrays}),
            'bad_bracket_spans': bad,
            'triple_angle_arrays': sum('<<<VALUE>>>' in json.dumps(value) for value in arrays),
            'rtsp_missing_version': sum(
                bool(value) and isinstance(value[0], str)
                and value[0].split(' ', 1)[0] in {
                    'OPTIONS', 'DESCRIBE', 'SETUP', 'PLAY', 'PAUSE', 'TEARDOWN',
                    'RECORD', 'GET_PARAMETER', 'SET_PARAMETER', 'ANNOUNCE',
                }
                and 'RTSP/1.0' not in value[0]
                for value in arrays
            ),
        })
    for channel in ('grammar', 'enrichment', 'plateau'):
        examples.extend(by_channel[channel][:3])
    summary = {
        'target': target, 'run': run, 'archive': str(path),
        'model_config': config.get('model') if config else None,
        'endpoint_config': config.get('endpoint') if config else None,
        'max_output_tokens': config.get('max_output_tokens') if config else None,
        'served_models': dict(collections.Counter(row.get('model_served') for row in calls if row.get('status') == 'ok')),
        'call_status': dict(collections.Counter(row.get('status') for row in calls)),
        'channel_counts': {key: len(value) for key, value in by_channel.items()},
        'channels': {},
        'grammar_outputs': grammar_array_counts,
        'pattern_count': pattern_count,
        'seed_count': len(seeds),
        'seed_counts': {},
        'replayable_enriched_paths': len(replay_paths),
        'replayable_enriched_status_examples': replay_paths[:5],
        'examples': examples,
    }
    path_codes = []
    path_sequences = []
    for name in replay_paths:
        match = re.search(r'/id:\d+:([^:]+):id:', name)
        if match:
            codes = match.group(1).split('-')
            path_codes.append(set(codes))
            path_sequences.append(codes)
    summary['replayable_status_path_counts'] = {
        code: sum(code in codes for codes in path_codes)
        for code in ('230', '530', '354', '250', '201', '202', '203', '400', '404', '454')
    }
    summary['replayable_transition_counts'] = {
        'ftp_331_to_230': sum(
            any(a == '331' and b == '230' for a, b in zip(codes, codes[1:]))
            for codes in path_sequences
        ),
        'smtp_354_to_250': sum(
            any(a == '354' and b == '250' for a, b in zip(codes, codes[1:]))
            for codes in path_sequences
        ),
        'rtsp_201_202_203': sum(
            any(codes[i:i + 3] == ['201', '202', '203'] for i in range(len(codes) - 2))
            for codes in path_sequences
        ),
    }
    for channel, values in by_channel.items():
        summary['channels'][channel] = {
            'calls': len(values),
            'missing_response_sidecar': sum(row['request_id'] not in responses for row in values),
            'finish_reasons': dict(collections.Counter(row['finish_reason'] for row in values)),
            'fence': sum(row['has_fence'] for row in values),
            'literal_crlf': sum(row['literal_crlf'] for row in values),
            'spaced_dot': sum(row['spaced_dot'] for row in values),
            'exact_dot': sum(row['exact_dot'] for row in values),
            'zero_arrays': sum(row.get('arrays') == 0 for row in values) if channel == 'grammar' else None,
            'arrays_total': sum(row.get('arrays', 0) for row in values),
        }
    for key in ('contains_fence', 'contains_literal_crlf', 'contains_unresolved_placeholder',
                'starts_fence', 'internal_blank', 'has_data', 'has_bdat', 'exact_dot', 'spaced_dot'):
        summary['seed_counts'][key] = sum(bool(seed.get(key)) for seed in seeds.values())
    if target == 'live555':
        summary['seed_counts'].update(
            regions=sum(seed['regions'] for seed in seeds.values()),
            blank_regions=sum(seed['blank_regions'] for seed in seeds.values()),
            seeds_with_blank_regions=sum(seed['blank_regions'] > 0 for seed in seeds.values()),
        )
    if target == 'bftpd':
        summary['login_pairs'] = dict(collections.Counter(
            ' / '.join(seed['login_pair']) for seed in seeds.values()
        ))
    summary['seed_examples'] = list(seeds.items())[:8]
    summary['problem_seed_examples'] = [item for item in seeds.items() if item[1].get('spaced_dot') or item[1].get('blank_regions', 0) > 0][:8]
    return summary


def main():
    rows = []
    for target in TARGETS:
        for run in (1, 2, 3):
            matches = glob.glob(str(SOURCE / f'results-{target}_ablation_native512_*' / f'out-{target}-loopfuzz_{run}.tar.gz'))
            if len(matches) != 1:
                raise RuntimeError(f'Expected one archive: {target} run {run}; found {len(matches)}')
            row = summarize_archive(Path(matches[0]), target, run)
            rows.append(row)
            print(target, run, row['seed_count'], row['channel_counts'], row['seed_counts'], flush=True)
            (OUT / 'native_runs.json').write_text(json.dumps(rows, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
