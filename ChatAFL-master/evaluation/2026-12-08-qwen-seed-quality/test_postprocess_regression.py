#!/usr/bin/env python3
"""Exercise the actual LoopFuzz seed writer and protocol region splitter."""

import pathlib
import subprocess
import tempfile


HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def build(source, dependency, output):
    subprocess.run(
        ["gcc", "-O0", "-ffunction-sections", "-fdata-sections",
         "-Wl,--gc-sections", "-I", str(ROOT / "LoopFuzz"),
         str(HERE / source), str(ROOT / "LoopFuzz" / dependency),
         "-o", str(output), "-lcurl", "-ljson-c", "-lpcre2-8", "-lpthread"],
        check=True,
    )


def main():
    with tempfile.TemporaryDirectory() as temp:
        temp = pathlib.Path(temp)
        writer = temp / "writer"
        splitter = temp / "splitter"
        build("seed_postprocess_harness.c", "chat-llm.c", writer)
        build("region_count_harness.c", "aflnet.c", splitter)

        smtp = temp / "smtp.raw"
        smtp.write_bytes((HERE / "enrich_SMTP_valid_recipient_raw.txt").read_bytes())
        smtp_seed = temp / "smtp.seed"
        subprocess.run([writer, smtp, "SMTP", smtp_seed], check=True)
        smtp_lines = smtp_seed.read_bytes().split(b"\r\n")
        assert b"." in smtp_lines, "SMTP DATA terminator was not normalized"
        assert b".  " not in smtp_lines

        terminal = temp / "terminal.raw"
        terminal.write_bytes(b"EHLO localhost\nMAIL FROM:<a@localhost>\n"
                             b"RCPT TO:<root@localhost>\nDATA\nbody\n.\n")
        terminal_seed = temp / "terminal.seed"
        subprocess.run([writer, terminal, "SMTP", terminal_seed], check=True)
        assert b"\r\n.\r\n" in terminal_seed.read_bytes(), "trailing DATA terminator was removed"

        mixed = temp / "mixed.raw"
        mixed.write_bytes(b"EHLO localhost\nDATA\nbody\n.  \\r\\n\nQUIT\n")
        mixed_seed = temp / "mixed.seed"
        subprocess.run([writer, mixed, "SMTP", mixed_seed], check=True)
        assert b"\r\n.\r\n" in mixed_seed.read_bytes(), "mixed terminator was not normalized"

        bdat = temp / "bdat.raw"
        bdat.write_bytes(b"EHLO localhost\nBDAT 4\n.  \nQUIT\n")
        bdat_seed = temp / "bdat.seed"
        subprocess.run([writer, bdat, "SMTP", bdat_seed], check=True)
        assert b".  " in bdat_seed.read_bytes().split(b"\r\n"), "BDAT body was rewritten"

        rtsp_seed = temp / "rtsp.seed"
        subprocess.run([writer, HERE / "enrich_RTSP_raw.txt", "RTSP", rtsp_seed], check=True)
        regions = subprocess.check_output([splitter, rtsp_seed, "rtsp"], text=True)
        assert regions.startswith("regions 12\n"), regions[:1000]
        assert not any(line.split()[1] == "4" for line in regions.splitlines()[1:]), regions

        bare = temp / "bare.raw"
        bare.write_bytes(b"OPTIONS rtsp://localhost/a RTSP/1.0\nCSeq: 1\n\\r\\n\\r\\n\n"
                         b"OPTIONS rtsp://localhost/a RTSP/1.0\nCSeq: 2\n\\r\\n\\r\\n\n")
        bare_seed = temp / "bare.seed"
        subprocess.run([writer, bare, "RTSP", bare_seed], check=True)
        bare_regions = subprocess.check_output([splitter, bare_seed, "rtsp"], text=True)
        assert bare_regions.startswith("regions 2\n"), bare_regions


if __name__ == "__main__":
    main()
