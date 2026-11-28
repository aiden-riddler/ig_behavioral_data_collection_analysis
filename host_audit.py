#!/usr/bin/env python3
"""
Host/SNI audit of a mitmproxy capture file.

Usage: python3 host_audit.py capture.mitm [capture2.mitm ...]
"""
import sys
from collections import Counter
from mitmproxy.io import FlowReader

KNOWN_META_SUFFIXES = (
    "instagram.com", "facebook.com", "fbcdn.net", "fbsbx.com",
    "whatsapp.net", "whatsapp.com", "cdninstagram.com", "fb.com",
    "fbcdn.com", "fbcdn-cdn.com", "facebook.net", "meta.com",
)


def classify(host):
    h = host.lower()
    if any(h == s or h.endswith("." + s) for s in KNOWN_META_SUFFIXES):
        return "meta"
    return "OTHER"


def main(paths):
    counts = Counter()
    classes = {}
    for path in paths:
        with open(path, "rb") as f:
            reader = FlowReader(f)
            for flow in reader.stream():
                req = getattr(flow, "request", None)
                if req is None:
                    continue
                host = req.pretty_host or req.host
                counts[host] += 1
                classes[host] = classify(host)

    print(f"{'HOST':45s} {'COUNT':>8s}  CLASS")
    for host, n in counts.most_common():
        print(f"{host:45s} {n:8d}  {classes[host]}")

    others = [h for h in counts if classes[h] == "OTHER"]
    print()
    if others:
        print(f"!! {len(others)} non-Meta host(s) found: {others}")
    else:
        print("No non-Meta hosts found in this capture.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 host_audit.py capture.mitm [capture2.mitm ...]")
        sys.exit(1)
    main(sys.argv[1:])
