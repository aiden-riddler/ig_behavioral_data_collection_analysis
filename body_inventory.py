#!/usr/bin/env python3
"""
Inventories every distinct (host, path) seen in a mitmproxy capture, decompresses
each request body (gzip/deflate/zstd/brotli, following Content-Encoding), and
classifies the first sample of each endpoint as json / form / binary-unknown,
printing the first 64 bytes in hex for manual inspection.

Usage: python3 body_inventory.py capture.mitm [capture2.mitm ...]
"""
import sys
import zlib
import gzip
from collections import defaultdict
from mitmproxy.io import FlowReader

try:
    import zstandard as zstd
except ImportError:
    zstd = None
try:
    import brotli
except ImportError:
    brotli = None


def decompress(raw, encoding):
    if not encoding:
        return raw
    encoding = encoding.lower()
    try:
        if "zstd" in encoding and zstd:
            return zstd.ZstdDecompressor().decompress(raw, max_output_size=50_000_000)
        if "gzip" in encoding:
            return gzip.decompress(raw)
        if "deflate" in encoding:
            return zlib.decompress(raw)
        if "br" in encoding and brotli:
            return brotli.decompress(raw)
    except Exception as e:
        return ("<<decompress failed: %s>>" % e).encode()
    return raw


def looks_like_json(b):
    s = b.lstrip()
    return s[:1] in (b"{", b"[")


def looks_like_form(b):
    try:
        s = b.decode("ascii", "strict")
    except Exception:
        return False
    if not s:
        return False
    printable = sum(1 for c in s[:200] if c.isprintable())
    return "=" in s and printable == len(s[:200])


def main(paths):
    buckets = defaultdict(lambda: {"count": 0, "sample": None})
    for path in paths:
        with open(path, "rb") as f:
            reader = FlowReader(f)
            for flow in reader.stream():
                req = getattr(flow, "request", None)
                if req is None or not req.content:
                    continue
                host = req.pretty_host or req.host
                p = req.path.split("?")[0]
                key = (host, p)
                enc = req.headers.get("content-encoding", "")
                body = decompress(req.content, enc)
                fmt = "json" if looks_like_json(body) else (
                    "form" if looks_like_form(body) else "binary/unknown"
                )
                b = buckets[key]
                b["count"] += 1
                if b["sample"] is None:
                    b["sample"] = (fmt, enc, body[:64])

    print(f"{'HOST':30s} {'PATH':50s} {'N':>5s}  {'FMT':10s} {'ENC':10s} FIRST64BYTES(hex)")
    for (host, p), b in sorted(buckets.items(), key=lambda kv: -kv[1]["count"]):
        fmt, enc, sample = b["sample"]
        print(f"{host:30s} {p[:50]:50s} {b['count']:5d}  {fmt:10s} {enc:10s} {sample.hex()}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 body_inventory.py capture.mitm [capture2.mitm ...]")
        sys.exit(1)
    main(sys.argv[1:])
