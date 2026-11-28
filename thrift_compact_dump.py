#!/usr/bin/env python3
"""
Schema-less Thrift Compact Protocol structural dumper.

Decompresses nothing itself -- point it at an already-decompressed .bin file
(e.g. the output of extract_cmsg.py). Walks the buffer as a sequence of
back-to-back TCompactProtocol structs (common for batched telemetry blobs)
and prints a structural tree: field id, wire type, and value (strings shown
decoded when printable, else hex-truncated; nested structs/lists/maps
recursed).

Usage: python3 thrift_compact_dump.py cmsg_001.thrift.bin [--max-structs N]
"""
import sys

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

TYPE_NAMES = {
    CT_STOP: "stop", CT_BOOLEAN_TRUE: "bool(true)", CT_BOOLEAN_FALSE: "bool(false)",
    CT_BYTE: "byte", CT_I16: "i16", CT_I32: "i32", CT_I64: "i64",
    CT_DOUBLE: "double", CT_BINARY: "binary/string", CT_LIST: "list",
    CT_SET: "set", CT_MAP: "map", CT_STRUCT: "struct",
}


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


def fmt_binary(b, limit=60):
    try:
        s = b.decode("utf-8")
        if s.isprintable() or all(ch in "\r\n\t" or ch.isprintable() for ch in s):
            return f"str({s[:limit]!r}{'...' if len(s) > limit else ''})"
    except Exception:
        pass
    return f"bytes[{len(b)}]({b[:limit].hex()}{'...' if len(b) > limit else ''})"


def read_collection_header(c):
    header = c.byte()
    size = header >> 4
    elem_type = header & 0x0F
    if size == 15:
        size = c.varint()
    return size, elem_type


def read_value(c, ctype, depth, out, indent):
    pad = "  " * depth
    if ctype in (CT_BOOLEAN_TRUE, CT_BOOLEAN_FALSE):
        out.append(f"{pad}bool = {ctype == CT_BOOLEAN_TRUE}")
    elif ctype == CT_BYTE:
        out.append(f"{pad}byte = {c.byte()}")
    elif ctype == CT_I16:
        out.append(f"{pad}i16 = {c.zigzag()}")
    elif ctype == CT_I32:
        out.append(f"{pad}i32 = {c.zigzag()}")
    elif ctype == CT_I64:
        out.append(f"{pad}i64 = {c.zigzag()}")
    elif ctype == CT_DOUBLE:
        import struct
        out.append(f"{pad}double = {struct.unpack('<d', c.bytes(8))[0]}")
    elif ctype == CT_BINARY:
        out.append(f"{pad}{fmt_binary(read_binary(c))}")
    elif ctype in (CT_LIST, CT_SET):
        size, elem_type = read_collection_header(c)
        out.append(f"{pad}{TYPE_NAMES.get(ctype)}<{TYPE_NAMES.get(elem_type, elem_type)}>[{size}]")
        for _ in range(size):
            read_value(c, elem_type, depth + 1, out, indent)
    elif ctype == CT_MAP:
        size = c.varint()
        if size == 0:
            out.append(f"{pad}map[0]")
            return
        kv_types = c.byte()
        ktype, vtype = kv_types >> 4, kv_types & 0x0F
        out.append(f"{pad}map<{TYPE_NAMES.get(ktype, ktype)},{TYPE_NAMES.get(vtype, vtype)}>[{size}]")
        for _ in range(size):
            read_value(c, ktype, depth + 1, out, indent)
            read_value(c, vtype, depth + 1, out, indent)
    elif ctype == CT_STRUCT:
        out.append(f"{pad}struct {{")
        read_struct(c, depth + 1, out, indent)
        out.append(f"{pad}}}")
    else:
        raise ValueError(f"unknown wire type {ctype} at offset {c.i}")


def read_struct(c, depth, out, indent):
    pad = "  " * depth
    last_fid = 0
    while True:
        header = c.byte()
        if header == CT_STOP:
            return
        delta = (header >> 4) & 0x0F
        ctype = header & 0x0F
        if delta == 0:
            fid = c.zigzag()
        else:
            fid = last_fid + delta
        last_fid = fid
        if ctype in (CT_BOOLEAN_TRUE, CT_BOOLEAN_FALSE):
            out.append(f"{pad}field {fid}: bool = {ctype == CT_BOOLEAN_TRUE}")
        else:
            out.append(f"{pad}field {fid}: {TYPE_NAMES.get(ctype, ctype)}")
            read_value(c, ctype, depth, out, indent)


def main(path, max_structs):
    with open(path, "rb") as f:
        buf = f.read()

    c = Cursor(buf)
    n = 0
    while not c.eof() and n < max_structs:
        start = c.i
        out = []
        try:
            out.append(f"===== struct #{n+1} starting at offset {start} =====")
            read_struct(c, 1, out, "  ")
            print("\n".join(out))
            print()
            n += 1
        except Exception as e:
            print(f"Stopped at offset {start}: {e}")
            print(f"Remaining bytes from here: {buf[start:start+64].hex()}")
            break

    print(f"Parsed {n} struct(s), consumed {c.i}/{len(buf)} bytes.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    max_structs = 50
    if "--max-structs" in sys.argv:
        i = sys.argv.index("--max-structs")
        max_structs = int(sys.argv[i + 1])
    main(sys.argv[1], max_structs)
