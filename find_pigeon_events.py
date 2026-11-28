#!/usr/bin/env python3
"""
Walks one or more decompressed pigeon cmsg Thrift Compact Protocol buffers,
parses them into nested Python structures (no truncation), locates every
event record matching the shape:
    {1: {1: <name str>}, 4: {1: <json payload str>}, 6: <int>, 9: <int>, 13: <uuid str>}
and prints the full name + full JSON payload for records whose name matches
any of a set of keywords (default: motor/sensor/gesture-related), using
WORD-BOUNDARY matching so "press" does not match inside "impression" etc.

Usage: python3 find_pigeon_events.py cmsg_001.thrift.bin [cmsg_002.thrift.bin ...] \
           [--keywords gesture,press,location,touch,scroll,swipe,tap,coordinate,velocity,pointer,motion,sensor,accel,gyro] \
           [--all]   # print every event name+payload regardless of keyword match
           [--out FILE]   # write full matches here instead of stdout; a name-count summary still prints to stdout
"""
import sys
import re

CT_STOP = 0
CT_BOOLEAN_TRUE = 1
CT_BOOLEAN_FALSE = 2
CT_BYTE = 3
CT_I16 = 4
CT_I32 = 5
CT_I64 = 6
CT_DOUBLE = 7
CT_BINARY = 8
CT_LIST = 9
CT_SET = 10
CT_MAP = 11
CT_STRUCT = 12


class Cursor:
    def __init__(self, buf):
        self.buf = buf
        self.i = 0

    def eof(self):
        return self.i >= len(self.buf)

    def byte(self):
        b = self.buf[self.i]
        self.i += 1
        return b

    def bytes(self, n):
        b = self.buf[self.i:self.i + n]
        self.i += n
        return b

    def varint(self):
        shift = 0
        result = 0
        while True:
            b = self.byte()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return result

    def zigzag(self):
        n = self.varint()
        return (n >> 1) ^ -(n & 1)


def read_binary(c):
    length = c.varint()
    if length < 0 or length > len(c.buf) - c.i:
        raise ValueError(f"implausible binary length {length} at offset {c.i}")
    return c.bytes(length)


def read_collection_header(c):
    header = c.byte()
    size = header >> 4
    elem_type = header & 0x0F
    if size == 15:
        size = c.varint()
    return size, elem_type


def read_value(c, ctype):
    if ctype == CT_BOOLEAN_TRUE:
        return True
    if ctype == CT_BOOLEAN_FALSE:
        return False
    if ctype == CT_BYTE:
        return c.byte()
    if ctype == CT_I16:
        return c.zigzag()
    if ctype == CT_I32:
        return c.zigzag()
    if ctype == CT_I64:
        return c.zigzag()
    if ctype == CT_DOUBLE:
        import struct
        return struct.unpack('<d', c.bytes(8))[0]
    if ctype == CT_BINARY:
        b = read_binary(c)
        try:
            return b.decode("utf-8")
        except Exception:
            return b
    if ctype in (CT_LIST, CT_SET):
        size, elem_type = read_collection_header(c)
        return [read_value(c, elem_type) for _ in range(size)]
    if ctype == CT_MAP:
        size = c.varint()
        if size == 0:
            return {}
        kv_types = c.byte()
        ktype, vtype = kv_types >> 4, kv_types & 0x0F
        return {read_value(c, ktype): read_value(c, vtype) for _ in range(size)}
    if ctype == CT_STRUCT:
        return read_struct(c)
    raise ValueError(f"unknown wire type {ctype} at offset {c.i}")


def read_struct(c):
    d = {}
    last_fid = 0
    while True:
        header = c.byte()
        if header == CT_STOP:
            return d
        delta = (header >> 4) & 0x0F
        ctype = header & 0x0F
        if delta == 0:
            fid = c.zigzag()
        else:
            fid = last_fid + delta
        last_fid = fid
        if ctype == CT_BOOLEAN_TRUE:
            d[fid] = True
        elif ctype == CT_BOOLEAN_FALSE:
            d[fid] = False
        else:
            d[fid] = read_value(c, ctype)
    return d


def walk_for_events(node, found):
    if isinstance(node, dict):
        name = node.get(1)
        if isinstance(name, dict) and isinstance(name.get(1), str):
            payload = node.get(4)
            payload_str = payload.get(1) if isinstance(payload, dict) else None
            if isinstance(payload_str, str):
                found.append({
                    "name": name.get(1),
                    "payload": payload_str,
                    "ts_ms": node.get(9),
                    "uuid": node.get(13),
                    "session_or_device_id": node.get(6),
                })
        for v in node.values():
            walk_for_events(v, found)
    elif isinstance(node, list):
        for v in node:
            walk_for_events(v, found)


def main(argv):
    keywords = ["gesture", "press", "location", "touch", "scroll", "swipe",
                "tap", "coordinate", "velocity", "pointer", "motion", "sensor",
                "accel", "gyro"]
    show_all = "--all" in argv
    out_path = None
    if "--out" in argv:
        i = argv.index("--out")
        out_path = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if "--keywords" in argv:
        i = argv.index("--keywords")
        keywords = argv[i + 1].split(",")
        argv = argv[:i] + argv[i + 2:]
    files = [a for a in argv if not a.startswith("--") and a not in keywords]
    files = [a for a in files if a.endswith(".bin") or a.endswith(".raw")]

    keyword_set = {k.lower() for k in keywords}

    def name_matches(name):
        # Tokenize on any non-alphanumeric run (handles snake_case, camelCase
        # boundaries are not split, but Instagram/Meta event names are snake_case)
        # and check for an exact token match, so "press" matches "ig_press_location_event"
        # but not "instagram_clips_viewer_link_impression" (token "impression" != "press").
        tokens = re.split(r"[^a-zA-Z0-9]+", name.lower())
        return bool(keyword_set & set(tokens))

    out = open(out_path, "w") if out_path else sys.stdout
    total_events = 0
    matched = 0
    name_counts = {}
    for path in files:
        with open(path, "rb") as f:
            buf = f.read()
        c = Cursor(buf)
        found = []
        while not c.eof():
            start = c.i
            try:
                struct_val = read_struct(c)
            except Exception as e:
                print(f"[{path}] stopped parsing at offset {start}: {e}", file=sys.stderr)
                break
            walk_for_events(struct_val, found)

        for ev in found:
            total_events += 1
            name = ev["name"]
            if show_all or name_matches(name):
                matched += 1
                name_counts[name] = name_counts.get(name, 0) + 1
                out.write(f"===== [{path}] {name}  (ts_ms={ev['ts_ms']}, uuid={ev['uuid']}) =====\n")
                out.write(ev["payload"] + "\n\n")

    if out_path:
        out.close()

    print(f"\nScanned {len(files)} file(s), {total_events} total event record(s) found, "
          f"{matched} matched keyword filter (keywords={keywords}, --all={show_all}).")
    if out_path:
        print(f"Full matches written to {out_path}")
    print("\nMatched event names (distinct, with counts):")
    for name, cnt in sorted(name_counts.items(), key=lambda kv: -kv[1]):
        print(f"  {cnt:4d}  {name}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
