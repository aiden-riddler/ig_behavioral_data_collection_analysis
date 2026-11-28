#!/usr/bin/env python3
"""
Dumps full request bodies for a given (host substring, path substring) pair from
a mitmproxy capture, without attempting manual decompression (mitmproxy's own
flow.request.content / .get_text() already handles that transparently on
versions where Content-Encoding is auto-decoded).

Usage: python3 body_dump.py capture.mitm <host-substring> <path-substring> [--limit N] [--hex]
"""
import sys
from mitmproxy.io import FlowReader


def main(argv):
    path = argv[0]
    host_sub = argv[1]
    path_sub = argv[2]
    limit = 5
    as_hex = False
    rest = argv[3:]
    if "--hex" in rest:
        as_hex = True
        rest.remove("--hex")
    if "--limit" in rest:
        i = rest.index("--limit")
        limit = int(rest[i + 1])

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
            n += 1
            print(f"===== #{n}  {host}{p}  ({len(req.content)} bytes)  "
                  f"content-type={req.headers.get('content-type','')!r}  "
                  f"content-encoding={req.headers.get('content-encoding','')!r} =====")
            body = req.content
            if as_hex:
                print(body[:2000].hex())
            else:
                try:
                    print(body[:4000].decode("utf-8", "replace"))
                except Exception as e:
                    print(f"<<could not decode as utf-8: {e}>>")
                    print(body[:2000].hex())
            print()
            if n >= limit:
                break

    if n == 0:
        print("No matching requests found.")


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
