#!/usr/bin/env python3
"""
Extracts the 'cmsg' multipart field from every pigeon_nest (or similarly-shaped
multipart) request in a mitmproxy capture, gunzips it, and writes each one to
its own .bin file for inspection / further decoding.

Usage: python3 extract_cmsg.py capture.mitm <host-substring> <path-substring> [outdir]
"""
import sys
import gzip
import os
from email.parser import BytesParser
from email.policy import default as email_default_policy
from mitmproxy.io import FlowReader


def split_multipart(content, boundary):
    # Build a minimal RFC2046-ish message for the email parser to split parts.
    boundary_bytes = boundary.encode()
    header = b"Content-Type: multipart/form-data; boundary=" + boundary_bytes + b"\r\n\r\n"
    msg = BytesParser(policy=email_default_policy).parsebytes(header + content)
    return msg.iter_parts() if msg.is_multipart() else []


def main(argv):
    path, host_sub, path_sub = argv[0], argv[1], argv[2]
    outdir = argv[3] if len(argv) > 3 else "/tmp/pigeon_cmsg"
    os.makedirs(outdir, exist_ok=True)

    n = 0
    with open(path, "rb") as f:
        reader = FlowReader(f)
        for flow in reader.stream():
            req = getattr(flow, "request", None)
            if req is None or not req.content:
                continue
            host = req.pretty_host or req.host
            p = req.path.split("?")[0]
            if host_sub not in host or path_sub not in p:
                continue
            ctype = req.headers.get("content-type", "")
            if "boundary=" not in ctype:
                continue
            boundary = ctype.split("boundary=", 1)[1].strip().strip('"')

            for part in split_multipart(req.content, boundary):
                cd = part.get("Content-Disposition", "")
                if 'name="cmsg"' not in cd:
                    continue
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                n += 1
                raw_path = os.path.join(outdir, f"cmsg_{n:03d}.raw")
                with open(raw_path, "wb") as out:
                    out.write(payload)
                try:
                    decompressed = gzip.decompress(payload)
                    dec_path = os.path.join(outdir, f"cmsg_{n:03d}.thrift.bin")
                    with open(dec_path, "wb") as out:
                        out.write(decompressed)
                    print(f"#{n}: {host}{p} -> {dec_path} ({len(decompressed)} bytes decompressed)")
                except Exception as e:
                    print(f"#{n}: {host}{p} -> {raw_path} (gzip decompress FAILED: {e}, {len(payload)} raw bytes)")

    if n == 0:
        print("No cmsg parts found matching that host/path filter.")
    else:
        print(f"\nWrote {n} cmsg payload(s) to {outdir}/")


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
