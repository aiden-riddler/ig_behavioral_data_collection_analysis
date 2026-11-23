#!/usr/bin/env python3
"""
Instagram capture deep-analysis: reads your saved capture.mitm (the raw,
lossless mitmproxy file) and produces THREE CSVs with fully decoded content:

  1. full_bodies.csv        -- every flow, with request/response bodies
                                decoded as far as possible (JSON parsed,
                                urlencoded forms parsed, multipart parts
                                decoded, signed_body split + parsed,
                                cmsg gzip+Thrift-walked, zca/auth decoded).
  2. ad_telemetry.csv        -- one row per (ad request x ad item returned):
                                the full behavioral signal payload you sent,
                                flattened into columns, next to the bid/
                                ranking internals that came back for that ad.
  3. graphql_engagement.csv -- every graphql_www call, categorized (direct
                                messages / engagement instrumentation /
                                monetization / experimentation / other),
                                with variables flattened into columns and
                                the response kept as decoded JSON.

USAGE
    python3 ig_deep_analysis.py capture.mitm
    python3 ig_deep_analysis.py capture.mitm --outdir ./analysis

This reads capture.mitm directly -- it does not need mitmdump running and
does not touch your original capture file.

Requires:
    pip install mitmproxy zstandard   (zstandard is needed to decode
    Instagram's zstd-compressed response bodies in full_bodies.csv -- the
    ad_telemetry/graphql passes use mitmproxy's own text accessor and
    don't need it, but full_bodies.csv will silently mislabel ~17% of
    responses as "binary" without it)
"""

import argparse
import base64
import csv
import gzip
import io
import json
import sys
import urllib.parse
from datetime import datetime, timezone


# ----------------------------------------------------------------------
# Generic helpers
# ----------------------------------------------------------------------

def flatten_json(obj, prefix="", out=None):
    """Flatten nested dict/list into dotted-key -> scalar columns."""
    if out is None:
        out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten_json(v, f"{prefix}{k}.", out)
    elif isinstance(obj, list):
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix.rstrip(".")] = json.dumps(obj, default=str)
        else:
            for i, v in enumerate(obj):
                flatten_json(v, f"{prefix}{i}.", out)
    else:
        out[prefix.rstrip(".")] = obj
    return out


def write_csv(path, rows):
    """Write rows (list of dicts) to CSV with a stable, union-of-keys header."""
    if not rows:
        with open(path, "w", newline="") as f:
            f.write("")
        print(f"  (no rows matched -- wrote empty {path})")
        return
    # Keep a sensible lead-column order, then the rest alphabetically.
    lead = [c for c in [
        "id", "timestamp", "method", "host", "path", "url", "status_code",
        "friendly_name", "category",
    ] if any(c in r for r in rows)]
    rest = sorted({k for r in rows for k in r.keys()} - set(lead))
    fieldnames = lead + rest
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (v if not isinstance(v, (dict, list)) else json.dumps(v, default=str))
                        for k, v in r.items()})
    print(f"  wrote {len(rows)} rows -> {path}")


# ----------------------------------------------------------------------
# Instagram-specific decoders
# ----------------------------------------------------------------------

def decode_b64_json(raw):
    """Decode a (possibly unpadded, possibly urlsafe) base64 blob as JSON/text."""
    if not raw:
        return None
    candidates = []
    for variant in (base64.b64decode, base64.urlsafe_b64decode):
        for pad in range(0, 4):
            try:
                candidates.append(variant(raw + ("=" * pad)))
            except Exception:
                pass
    for data in candidates:
        try:
            text = data.decode("utf-8")
        except Exception:
            continue
        try:
            return json.loads(text)
        except Exception:
            if text.strip():
                return text
    return None


def decode_zca(headers):
    raw = headers.get("x-meta-zca")
    if not raw:
        return None
    return decode_b64_json(raw)


def decode_igt_auth(headers):
    auth = headers.get("authorization", "")
    if not auth.startswith("Bearer IGT:"):
        return None
    parts = auth.split(":", 2)
    if len(parts) < 3:
        return None
    return decode_b64_json(parts[2])


def decode_signed_body(text):
    """'signed_body=SIG.<json>' (already url-decoded) -> {'signature', 'payload'}."""
    try:
        parsed = urllib.parse.parse_qs(text, keep_blank_values=True)
    except Exception:
        return None
    if "signed_body" not in parsed:
        return None
    val = parsed["signed_body"][0]
    sig, _, payload = val.partition(".")
    try:
        payload_obj = json.loads(payload)
    except Exception:
        payload_obj = payload
    return {"signature": sig, "payload": payload_obj}


# ---- minimal Thrift compact-protocol walker (schema-less, best effort) ----

class ThriftCompactReader:
    def __init__(self, data):
        self.buf = io.BytesIO(data)

    def read_byte(self):
        b = self.buf.read(1)
        if not b:
            raise EOFError
        return b[0]

    def read_varint(self):
        result, shift = 0, 0
        while True:
            b = self.read_byte()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return result

    def read_zigzag(self):
        n = self.read_varint()
        return (n >> 1) ^ -(n & 1)

    def read_binary(self):
        length = self.read_varint()
        data = self.buf.read(length)
        try:
            return data.decode("utf-8")
        except Exception:
            return base64.b64encode(data).decode("ascii")

    def read_value(self, type_id):
        if type_id in (1, 2):
            return type_id == 1
        if type_id == 3:
            return self.read_byte()
        if type_id in (4, 5, 6):
            return self.read_zigzag()
        if type_id == 7:
            return base64.b64encode(self.buf.read(8)).decode("ascii")
        if type_id == 8:
            return self.read_binary()
        if type_id in (9, 10):
            header = self.read_byte()
            size = header >> 4
            elem_type = header & 0x0F
            if size == 15:
                size = self.read_varint()
            return [self.read_value(elem_type) for _ in range(size)]
        if type_id == 11:
            size = self.read_varint()
            if size == 0:
                return {}
            types_byte = self.read_byte()
            key_type, val_type = types_byte >> 4, types_byte & 0x0F
            return {str(self.read_value(key_type)): self.read_value(val_type) for _ in range(size)}
        if type_id == 12:
            return self.read_struct()
        return None

    def read_struct(self, max_fields=500):
        fields, last_id, count = {}, 0, 0
        while True:
            count += 1
            if count > max_fields:
                fields["_truncated"] = True
                break
            header = self.read_byte()
            if header == 0:
                break
            delta, type_id = header >> 4, header & 0x0F
            field_id = self.read_zigzag() if delta == 0 else last_id + delta
            last_id = field_id
            fields[f"f{field_id}"] = self.read_value(type_id)
        return fields


def decode_cmsg_thrift(raw_bytes):
    try:
        decompressed = gzip.decompress(raw_bytes)
    except Exception:
        decompressed = raw_bytes
    try:
        structure = ThriftCompactReader(decompressed).read_struct()
        if structure:
            return structure
    except Exception:
        pass
    return {"_undecoded_len": len(decompressed),
            "_preview_b64": base64.b64encode(decompressed[:64]).decode("ascii")}


# ----------------------------------------------------------------------
# Generic body decoding (used by full_bodies.csv)
# ----------------------------------------------------------------------

MEDIA_CONTENT_TYPES = ("image/", "video/", "audio/", "font/", "application/octet-stream")

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
GZIP_MAGIC = b"\x1f\x8b"


def maybe_decompress(headers, raw):
    """mitmproxy's raw_content is pre-decompression. Instagram sends gzip
    (requests) and zstd (most responses), and doesn't always set a usable
    content-encoding header, so detect by magic bytes too."""
    if not raw:
        return raw
    encoding = (headers.get("content-encoding") or "").lower()
    tried = []
    if "zstd" in encoding or raw[:4] == ZSTD_MAGIC:
        tried.append("zstd")
    if "gzip" in encoding or raw[:2] == GZIP_MAGIC:
        tried.append("gzip")
    if "br" in encoding:
        tried.append("brotli")
    if "deflate" in encoding:
        tried.append("deflate")
    for method in tried:
        try:
            if method == "gzip":
                return gzip.decompress(raw)
            if method == "zstd":
                import zstandard
                return zstandard.ZstdDecompressor().decompress(raw, max_output_size=100 * 1024 * 1024)
            if method == "brotli":
                import brotli
                return brotli.decompress(raw)
            if method == "deflate":
                import zlib
                return zlib.decompress(raw)
        except Exception:
            continue
    return raw


def decode_body(headers, raw_content):
    """Return (body_type, decoded) for a request or response body."""
    if not raw_content:
        return "empty", None

    raw_content = maybe_decompress(headers, raw_content)
    ctype = (headers.get("content-type") or "").lower()

    # Media/binary we don't want to dump into a CSV -- just note size.
    if any(ctype.startswith(m) for m in MEDIA_CONTENT_TYPES) and "json" not in ctype:
        return "binary_media", {"_len": len(raw_content)}

    if "multipart/form-data" in ctype:
        try:
            boundary = ctype.split("boundary=")[1].strip().encode()
        except IndexError:
            return "multipart_unparsed", {"_len": len(raw_content)}
        parts = {}
        for chunk in raw_content.split(b"--" + boundary):
            if b'name="' not in chunk:
                continue
            name = chunk.split(b'name="')[1].split(b'"')[0].decode("utf-8", "replace")
            body_part = chunk.split(b"\r\n\r\n", 1)
            if len(body_part) < 2:
                continue
            value = body_part[1].rsplit(b"\r\n--", 1)[0].rstrip(b"\r\n")
            if name == "cmsg":
                parts[name] = decode_cmsg_thrift(value)
            else:
                try:
                    parts[name] = value.decode("utf-8")
                except Exception:
                    parts[name] = base64.b64encode(value).decode("ascii")
        return "multipart", parts

    try:
        text = raw_content.decode("utf-8")
    except Exception:
        return "binary", {"_len": len(raw_content),
                           "_preview_b64": base64.b64encode(raw_content[:64]).decode("ascii")}

    if "application/json" in ctype or (text.strip().startswith(("{", "["))):
        try:
            return "json", json.loads(text)
        except Exception:
            pass

    if "application/x-www-form-urlencoded" in ctype or "signed_body=" in text:
        sb = decode_signed_body(text)
        if sb:
            return "signed_body", sb
        try:
            parsed = urllib.parse.parse_qs(text, keep_blank_values=True)
            flat = {k: (v[0] if len(v) == 1 else v) for k, v in parsed.items()}
            # try to JSON-decode any field that looks like JSON (e.g. 'variables')
            for k, v in list(flat.items()):
                if isinstance(v, str) and v.strip().startswith(("{", "[")):
                    try:
                        flat[k] = json.loads(v)
                    except Exception:
                        pass
            return "urlencoded", flat
        except Exception:
            pass

    return "text", text


# ----------------------------------------------------------------------
# Pass 1: full_bodies.csv
# ----------------------------------------------------------------------

def build_full_bodies_row(idx, flow):
    req, resp = flow.request, flow.response
    row = {
        "id": idx,
        "timestamp": datetime.fromtimestamp(req.timestamp_start, tz=timezone.utc).isoformat(),
        "method": req.method,
        "host": req.pretty_host,
        "path": req.path.split("?")[0],
        "url": req.pretty_url,
        "status_code": resp.status_code if resp else None,
    }

    req_type, req_decoded = decode_body(req.headers, req.raw_content)
    row["request_body_type"] = req_type
    row["request_body_decoded"] = json.dumps(req_decoded, default=str) if req_decoded is not None else None

    if resp:
        resp_type, resp_decoded = decode_body(resp.headers, resp.raw_content)
        row["response_body_type"] = resp_type
        row["response_body_decoded"] = json.dumps(resp_decoded, default=str) if resp_decoded is not None else None
    else:
        row["response_body_type"] = None
        row["response_body_decoded"] = None

    zca = decode_zca(req.headers)
    if zca is not None:
        row["zca_decoded"] = json.dumps(zca, default=str)
    auth = decode_igt_auth(req.headers)
    if isinstance(auth, dict):
        row["auth_ds_user_id"] = auth.get("ds_user_id")
        row["auth_sessionid"] = auth.get("sessionid")

    return row


# ----------------------------------------------------------------------
# Pass 2: ad_telemetry.csv
# ----------------------------------------------------------------------

def is_ad_flow(flow):
    req = flow.request
    if "/ads/" in req.path:
        return True
    tags = req.headers.get("x-fb-request-analytics-tags", "")
    if '"is_ad":"1"' in tags:
        return True
    fn = (req.headers.get("x-fb-friendly-name") or "")
    return "ad" in fn.lower() and "load" not in fn.lower()


def extract_ad_items(resp_json):
    """Walk the known ad response shape and yield (ad_summary_dict) per ad item."""
    items = []
    if not isinstance(resp_json, dict):
        return items
    for media in resp_json.get("ad_media_items", []) or []:
        for inner in media.get("items", []) or []:
            injected = inner.get("injected", {}) or {}
            bid_info = (injected.get("ads_debug_info") or {}).get("adsBidInfo", {}) or {}
            rank_info = (injected.get("ads_debug_info") or {}).get("adsRankingInfo", {}) or {}
            items.append({
                "ad_id": inner.get("ad_id"),
                "ad_title": media.get("ad_title") or inner.get("ad_title"),
                "advertiser_page_id": inner.get("page_id"),
                "fb_page_url": inner.get("fb_page_url"),
                "adtaxon_category": inner.get("adtaxon_i18n_top1_l7_prediction"),
                "optimization_goal": inner.get("optimization_goal_name"),
                "ecpmBid": bid_info.get("ecpmBid"),
                "ecpmPrice": bid_info.get("ecpmPrice"),
                "predicted_ctr": bid_info.get("ectr"),
                "predicted_cvr": bid_info.get("ecvr"),
                "user_dollar_value": (bid_info.get("organicBidInfo") or {}).get("userDollarValue"),
                "organic_rank": rank_info.get("organicRank"),
                "total_bid_rank": rank_info.get("totalBidRank"),
                "ecps_bid_rank": rank_info.get("ecpsBidRank"),
                "demographics_rule": inner.get("demographics_rule_oc"),
            })
    return items


def build_ad_rows(idx, flow):
    req, resp = flow.request, flow.response
    base = {
        "id": idx,
        "timestamp": datetime.fromtimestamp(req.timestamp_start, tz=timezone.utc).isoformat(),
        "method": req.method, "host": req.pretty_host, "path": req.path.split("?")[0],
        "url": req.pretty_url, "status_code": resp.status_code if resp else None,
    }

    sb = decode_signed_body(req.get_text(strict=False) or "")
    if sb and isinstance(sb.get("payload"), dict):
        payload = dict(sb["payload"])
        # the behavioral block is itself a JSON string inside the payload
        signals_raw = payload.pop("session_level_signals", None)
        flat = flatten_json(payload, prefix="req.")
        if isinstance(signals_raw, str):
            try:
                signals = json.loads(signals_raw)
                flat.update(flatten_json(signals, prefix="signal."))
            except Exception:
                flat["signal._raw"] = signals_raw
        base.update(flat)

    ad_items = []
    if resp:
        try:
            resp_json = json.loads(resp.get_text(strict=False) or "")
            ad_items = extract_ad_items(resp_json)
        except Exception:
            pass

    if not ad_items:
        return [dict(base)]  # still record the telemetry even if no ad came back

    return [dict(base, **{f"ad.{k}": v for k, v in item.items()}) for item in ad_items]


# ----------------------------------------------------------------------
# Pass 3: graphql_engagement.csv
# ----------------------------------------------------------------------

ENGAGEMENT_NAMES = {
    "ScreenTimeSyncV3Mutation", "LogInboxTrayItemImpression", "LikeMutation",
    "InboxTrayRequest", "CreatorSelfViewInsights", "IGDirectItemSeenMutation",
}
MONETIZATION_NAMES = {
    "QuickPromotionSurfaceQueryV3", "LeadGenDeepLinkQuery", "IGShoppingExperimentCheckBool",
    "IGPremiumReactionPackQuery",
}
EXPERIMENT_NAMES_HINTS = ("Survey", "ProactiveWarningBanner", "BloksAppRootQuery", "NativeMLModelQuery")


def categorize_graphql(friendly_name):
    if not friendly_name:
        return "unknown"
    low = friendly_name.lower()
    if "direct" in low or "thread" in low:
        return "direct_messages"
    if friendly_name in ENGAGEMENT_NAMES:
        return "engagement_instrumentation"
    if friendly_name in MONETIZATION_NAMES:
        return "monetization"
    if any(h.lower() in low for h in EXPERIMENT_NAMES_HINTS):
        return "experimentation"
    return "other"


def is_graphql_flow(flow):
    return "graphql_www" in flow.request.path or "graphql" in flow.request.path


def build_graphql_row(idx, flow):
    req, resp = flow.request, flow.response
    row = {
        "id": idx,
        "timestamp": datetime.fromtimestamp(req.timestamp_start, tz=timezone.utc).isoformat(),
        "method": req.method, "host": req.pretty_host, "path": req.path.split("?")[0],
        "url": req.pretty_url, "status_code": resp.status_code if resp else None,
    }

    friendly = req.headers.get("x-fb-friendly-name") or req.headers.get("x-root-field-name")
    doc_id = req.headers.get("x-client-doc-id")
    variables = None

    body_text = req.get_text(strict=False) or ""
    try:
        parsed = urllib.parse.parse_qs(body_text, keep_blank_values=True)
        friendly = friendly or (parsed.get("fb_api_req_friendly_name", [None])[0])
        doc_id = doc_id or (parsed.get("client_doc_id", [None])[0])
        var_raw = parsed.get("variables", [None])[0]
        if var_raw:
            try:
                variables = json.loads(var_raw)
            except Exception:
                variables = var_raw
    except Exception:
        pass

    row["friendly_name"] = friendly
    row["category"] = categorize_graphql(friendly)
    row["graphql_doc_id"] = doc_id

    if isinstance(variables, dict):
        row.update(flatten_json(variables, prefix="variables."))
    elif variables is not None:
        row["variables_raw"] = variables

    if resp:
        try:
            resp_json = json.loads(resp.get_text(strict=False) or "")
            row["response_decoded"] = json.dumps(resp_json, default=str)
        except Exception:
            row["response_decoded"] = None

    auth = decode_igt_auth(req.headers)
    if isinstance(auth, dict):
        row["auth_ds_user_id"] = auth.get("ds_user_id")

    return row


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", help="Path to your capture.mitm file")
    ap.add_argument("--outdir", default=".", help="Directory to write the three CSVs into")
    args = ap.parse_args()

    from mitmproxy import io as mitm_io

    full_rows, ad_rows, graphql_rows = [], [], []

    with open(args.capture, "rb") as f:
        reader = mitm_io.FlowReader(f)
        idx = 0
        for flow in reader.stream():
            if flow.type != "http":
                continue
            idx += 1
            try:
                full_rows.append(build_full_bodies_row(idx, flow))
            except Exception as e:
                full_rows.append({"id": idx, "url": getattr(flow.request, "pretty_url", "?"),
                                   "request_body_decoded": f"ERROR: {e}"})

            try:
                if is_ad_flow(flow):
                    ad_rows.extend(build_ad_rows(idx, flow))
            except Exception as e:
                ad_rows.append({"id": idx, "url": flow.request.pretty_url, "error": str(e)})

            try:
                if is_graphql_flow(flow):
                    graphql_rows.append(build_graphql_row(idx, flow))
            except Exception as e:
                graphql_rows.append({"id": idx, "url": flow.request.pretty_url, "error": str(e)})

    import os
    os.makedirs(args.outdir, exist_ok=True)
    print(f"Processed {idx} HTTP flows from {args.capture}\n")

    write_csv(os.path.join(args.outdir, "full_bodies.csv"), full_rows)
    write_csv(os.path.join(args.outdir, "ad_telemetry.csv"), ad_rows)
    write_csv(os.path.join(args.outdir, "graphql_engagement.csv"), graphql_rows)


if __name__ == "__main__":
    main()
