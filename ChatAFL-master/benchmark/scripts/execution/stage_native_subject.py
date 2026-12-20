#!/usr/bin/env python3
"""Stage current runtime scripts and StateAFL replay seeds into experiments."""
import pathlib
import shutil
import struct
import sys

SUBJECTS = {
    'lightftp': 'FTP/LightFTP', 'bftpd': 'FTP/BFTPD',
    'proftpd': 'FTP/ProFTPD', 'pure-ftpd': 'FTP/PureFTPD',
    'exim': 'SMTP/Exim', 'live555': 'RTSP/Live555',
    'kamailio': 'SIP/Kamailio', 'forked-daapd': 'DAAP/forked-daapd',
    'lighttpd1': 'HTTP/Lighttpd1', 'mosquitto': 'MQTT/Mosquitto',
}

def stage(target, destination, subject=None):
    if subject:
        subject = pathlib.Path(subject)
    else:
        repo = pathlib.Path(__file__).resolve().parents[3]
        subject = repo / 'benchmark/subjects' / SUBJECTS[target]
    destination.mkdir(parents=True, exist_ok=True)
    for source, name in [('run.sh', 'run'), ('cov_script.sh', 'cov_script')]:
        shutil.copy2(subject / source, destination / name)
        (destination / name).chmod(0o755)
    for seeds in subject.glob('in-*-replay'):
        shutil.copytree(seeds, destination / seeds.name, dirs_exist_ok=True)
    if target == 'forked-daapd':
        shutil.copytree(subject / 'in-daap-single', destination / 'in-daap-single', dirs_exist_ok=True)
    if target == 'lighttpd1':
        # The original HTTP corpus stores one complete request per file.
        # StateAFL's generic parser expects a little-endian u32 length header.
        replay = destination / 'in-http-replay'
        replay.mkdir(exist_ok=True)
        for seed in (subject / 'in-http').iterdir():
            if seed.is_file():
                data = seed.read_bytes()
                (replay / seed.name).write_bytes(struct.pack('<I', len(data)) + data)

if __name__ == '__main__':
    stage(sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
