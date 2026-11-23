#!/usr/bin/env python3
"""
General Instagram behavioral-data summary -- not just ads.

Pulls together EVERY behavioral signal your capture contains, from
whichever of the three ig_deep_analysis.py CSVs you give it:

  --ad-telemetry ad_telemetry.csv   taps (like/share/comment/gesture) and
                                     per-reel/post dwell time -- this data
                                     rides on the ad-request endpoint but
                                     is NOT ad-specific, it's Instagram's
                                     general engagement telemetry
  --graphql graphql_engagement.csv  explicit actions found in GraphQL
                                     calls (likes, DM-seen, DM-share,
                                     inbox-impression) PLUS Instagram's own
                                     official screen-time measurements
                                     (ScreenTimeSyncV3Mutation -- the same
                                     numbers that power Instagram's own
                                     "Your Activity > Time spent" screen)
  --full-bodies full_bodies.csv     "seen" batches from write_seen_state
                                     (which reels/posts got marked as
                                     viewed, even without an exact dwell
                                     time attached)

You can pass any subset of the three; each adds more signal. At least one
is required.

OUTPUTS (written to --outdir)
  behavioral_events.csv     every tap/dwell/seen event, time-sorted, with
                              time_since_prev_event_sec
  reel_dwell_summary.csv    time spent per individual reel/post (media_id),
                              ranked by total dwell time
  screen_time_intervals.csv Instagram's own FOREGROUND / MESSAGING screen
                              -time measurements, as it reported them
  session_summary.csv       usage broken into sessions by inactivity gap
  taps_summary.csv          counts of every explicit action, across all
                              sources
A human-readable report is also printed to stdout.

USAGE
    python3 ig_general_behavior_summary.py \\
        --ad-telemetry ad_telemetry.csv \\
        --graphql graphql_engagement.csv \\
        --full-bodies full_bodies.csv \\
        --outdir ./behavior

Requires: pip install pandas
"""

import argparse
import json
import os
from datetime import datetime, timezone

import pandas as pd

# ----------------------------------------------------------------------
# Shared helpers
# ----------------------------------------------------------------------

def parse_json_cell(val):
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return None
    if isinstance(val, (list, dict)):
        return val
    if not isinstance(val, str):
        return None
    try:
        return json.loads(val)
    except Exception:
        return None


def epoch_ms_to_iso(ms):
    try:
        ms = float(ms)
    except (TypeError, ValueError):
        return None
    if ms <= 0:
        return None
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()


def epoch_s_to_iso(s):
    try:
        s = float(s)
    except (TypeError, ValueError):
        return None
    if s <= 0:
        return None
    return datetime.fromtimestamp(s, tz=timezone.utc).isoformat()


# ----------------------------------------------------------------------
# Source A: ad_telemetry.csv -- taps + dwell (NOT ad-specific; this is
# the general engagement telemetry Instagram attaches to every ad-slot
# request, covering your whole recent scrolling activity)
# ----------------------------------------------------------------------

CLICK_EVENT_COLUMNS = [
    "req.like", "req.share", "req.comment_post", "req.comment_button",
    "req.gesture", "req.card_view", "req.dwell_trig_afi_impression",
]
VIEW_EVENT_COLUMNS = {
    "req.organic_realtime_information": "organic_view",
    "req.ad_and_netego_realtime_information": "ad_or_netego_view",
}


def extract_click_events(row, col):
    events = []
    items = parse_json_cell(row.get(col))
    if not isinstance(items, list):
        return events
    event_type = col.replace("req.", "")
    for item in items:
        if not isinstance(item, dict):
            continue
        events.append({
            "event_time": epoch_ms_to_iso(item.get("click_timestamp")),
            "event_type": event_type, "source": "ad_telemetry",
            "author_id": item.get("author_id"), "item_id": item.get("item_id"),
            "media_id": item.get("click_media_id"),
            "gesture_action_type": item.get("gesture_action_type"),
            "dwell_ms": None, "request_id": row.get("id"),
        })
    return events


def extract_view_events(row, col, label):
    events = []
    items = parse_json_cell(row.get(col))
    if not isinstance(items, list):
        return events
    for item in items:
        if not isinstance(item, dict):
            continue
        for seen in (item.get("seen_states") or []):
            if not isinstance(seen, dict):
                continue
            dwell_list = seen.get("media_time_spent")
            dwell_ms = None
            if isinstance(dwell_list, list):
                positive = [d for d in dwell_list if isinstance(d, (int, float)) and d > 0]
                if positive:
                    dwell_ms = sum(positive)
            events.append({
                "event_time": epoch_ms_to_iso(seen.get("impression_timestamp")),
                "event_type": label, "source": "ad_telemetry",
                "author_id": None, "item_id": item.get("item_id"),
                "media_id": seen.get("media_id"), "gesture_action_type": None,
                "dwell_ms": dwell_ms, "request_id": row.get("id"),
            })
    return events


def load_ad_telemetry_events(path):
    df = pd.read_csv(path, low_memory=False)
    df = df.drop_duplicates(subset=["id"]).reset_index(drop=True)
    events = []
    for _, row in df.iterrows():
        for col in CLICK_EVENT_COLUMNS:
            if col in df.columns:
                events.extend(extract_click_events(row, col))
        for col, label in VIEW_EVENT_COLUMNS.items():
            if col in df.columns:
                events.extend(extract_view_events(row, col, label))
    return events


# ----------------------------------------------------------------------
# Source B: graphql_engagement.csv -- explicit actions + official
# screen-time sync
# ----------------------------------------------------------------------

GRAPHQL_ACTION_EVENT = {
    "LikeMutation": "like",
    "IGDirectItemSeenMutation": "dm_item_seen",
    "IGDirectClipShareMutationWithResponse": "dm_share",
    "LogInboxTrayItemImpression": "inbox_tray_impression",
    "IGDirectItemUnsendMutation": "dm_unsend",
    "IGQuickPromotionActionMutation": "quick_promotion_action",
}


def load_graphql_action_events(path):
    df = pd.read_csv(path, low_memory=False)
    events = []
    for _, row in df.iterrows():
        fn = row.get("friendly_name")
        event_type = GRAPHQL_ACTION_EVENT.get(fn)
        if not event_type:
            continue
        media_id = None
        for key in ("variables.data.carousel_media_id", "variables.ig_media_igid",
                    "variables.data.item_id", "variables.data.chaining_seed_media_id"):
            if key in row and pd.notna(row.get(key)):
                media_id = row.get(key)
                break
        events.append({
            "event_time": row.get("timestamp"), "event_type": event_type,
            "source": "graphql", "author_id": None, "item_id": None,
            "media_id": media_id, "gesture_action_type": None, "dwell_ms": None,
            "request_id": row.get("id"),
        })
    return events


def load_screen_time_intervals(path):
    df = pd.read_csv(path, low_memory=False)
    st = df[df["friendly_name"] == "ScreenTimeSyncV3Mutation"]
    if st.empty:
        return pd.DataFrame()
    interval_cols = [c for c in st.columns
                      if c.startswith("variables.data.unified_payload.intervals.")]
    max_idx = 0
    for c in interval_cols:
        try:
            idx = int(c.split(".intervals.")[1].split(".")[0])
            max_idx = max(max_idx, idx)
        except (IndexError, ValueError):
            pass
    rows = []
    for _, row in st.iterrows():
        for i in range(max_idx + 1):
            prefix = f"variables.data.unified_payload.intervals.{i}."
            duration = row.get(prefix + "duration_s")
            if pd.isna(duration):
                continue
            rows.append({
                "sync_request_time": row.get("timestamp"),
                "event_time": epoch_s_to_iso(row.get(prefix + "start_walltime_s")),
                "tag": row.get(prefix + "tag"),
                "duration_s_reported": duration,
                "tracker_code": row.get(prefix + "tracker_code"),
                "start_event": row.get(prefix + "start_event"),
                "end_event": row.get(prefix + "end_event"),
            })
    out = pd.DataFrame(rows)
    if out.empty:
        return out
    out["event_time"] = pd.to_datetime(out["event_time"], utc=True, errors="coerce")
    out = out.sort_values(["tag", "event_time"]).reset_index(drop=True)
    out["delta_from_prev_same_tag_s"] = out.groupby("tag")["duration_s_reported"].diff()
    return out


# ----------------------------------------------------------------------
# Source C: full_bodies.csv -- "seen" batches
# ----------------------------------------------------------------------

def load_seen_batches(path):
    df = pd.read_csv(path, low_memory=False)
    wss = df[df["path"] == "/api/v1/clips/write_seen_state/"]
    events = []
    for _, row in wss.iterrows():
        decoded = parse_json_cell(row.get("request_body_decoded"))
        if not isinstance(decoded, dict):
            continue
        payload = decoded.get("payload") if "payload" in decoded else decoded
        if not isinstance(payload, dict):
            continue
        impressions = parse_json_cell(payload.get("impressions")) or []
        if not isinstance(impressions, list):
            continue
        for media_id in impressions:
            events.append({
                "event_time": row.get("timestamp"), "event_type": "marked_seen",
                "source": "full_bodies", "author_id": None, "item_id": None,
                "media_id": media_id, "gesture_action_type": None, "dwell_ms": None,
                "request_id": row.get("id"),
            })
    return events


# ----------------------------------------------------------------------
# Combine + summarize
# ----------------------------------------------------------------------

def build_timeline(events, session_gap):
    if not events:
        return pd.DataFrame()
    df = pd.DataFrame(events)
    df["event_time"] = pd.to_datetime(df["event_time"], utc=True, errors="coerce")
    df = df.dropna(subset=["event_time"]).sort_values("event_time").reset_index(drop=True)
    df["time_since_prev_event_sec"] = df["event_time"].diff().dt.total_seconds()
    df["time_since_prev_same_type_sec"] = (
        df.groupby("event_type")["event_time"].diff().dt.total_seconds()
    )
    new_session = (df["time_since_prev_event_sec"].isna()) | \
                   (df["time_since_prev_event_sec"] > session_gap)
    df["session_index"] = new_session.cumsum()
    return df


def build_reel_dwell_summary(df):
    dwell_rows = df[df["event_type"].isin(["organic_view", "ad_or_netego_view"]) & df["dwell_ms"].notna()]
    if dwell_rows.empty:
        return pd.DataFrame()
    out = dwell_rows.groupby("media_id").agg(
        total_dwell_sec=("dwell_ms", lambda s: s.sum() / 1000.0),
        view_count=("dwell_ms", "count"),
        first_seen=("event_time", "min"),
        last_seen=("event_time", "max"),
        category=("event_type", lambda s: s.iloc[0]),
    ).reset_index().sort_values("total_dwell_sec", ascending=False)
    return out


def build_session_summary(df):
    if df.empty:
        return pd.DataFrame()
    rows = []
    for idx, grp in df.groupby("session_index"):
        start, end = grp["event_time"].min(), grp["event_time"].max()
        rows.append({
            "session_index": idx, "start": start.isoformat(), "end": end.isoformat(),
            "duration_sec": (end - start).total_seconds(), "event_count": len(grp),
            "total_dwell_sec": grp["dwell_ms"].dropna().sum() / 1000.0,
            "unique_media": grp["media_id"].dropna().nunique(),
            **{f"count.{k}": v for k, v in grp["event_type"].value_counts().to_dict().items()},
        })
    return pd.DataFrame(rows)


def print_report(df, reel_df, session_df, screen_time_df):
    print("=" * 72)
    print("GENERAL INSTAGRAM BEHAVIORAL SUMMARY (all sources combined)")
    print("=" * 72)

    if df.empty:
        print("No timestamped behavioral events were found.")
    else:
        span_start, span_end = df["event_time"].min(), df["event_time"].max()
        print(f"\nCaptured window : {span_start} -> {span_end} "
              f"({(span_end - span_start).total_seconds()/60:.1f} min)")
        print(f"Total events     : {len(df)}  (from: {', '.join(sorted(df['source'].unique()))})")

        print("\nEvent type breakdown:")
        for etype, count in df["event_type"].value_counts().items():
            print(f"  {etype:28s} {count:5d}")

        gaps = df["time_since_prev_event_sec"].dropna()
        if not gaps.empty:
            print(f"\nTime between consecutive events (s): min={gaps.min():.2f} "
                  f"median={gaps.median():.2f} mean={gaps.mean():.2f} max={gaps.max():.2f}")

        gestures = df[df["event_type"] == "gesture"]
        if not gestures.empty:
            print("\nGesture breakdown:")
            for g, c in gestures["gesture_action_type"].value_counts().items():
                print(f"  {g:28s} {c:5d}")

    if not reel_df.empty:
        print(f"\nTime spent per reel/post -- top 10 of {len(reel_df)} distinct items:")
        for _, r in reel_df.head(10).iterrows():
            print(f"  media {str(r['media_id'])[:24]:24s} {r['total_dwell_sec']:7.1f}s "
                  f"over {int(r['view_count'])} view(s)  [{r['category']}]")
        print(f"  total measured dwell across all items: {reel_df['total_dwell_sec'].sum():.1f}s")

    if not screen_time_df.empty:
        print("\nInstagram's own official screen-time sync "
              "(what powers 'Your Activity > Time spent'):")
        for tag, grp in screen_time_df.groupby("tag"):
            resets = (grp["delta_from_prev_same_tag_s"] < 0).sum()
            last = grp.iloc[-1]
            print(f"  {tag:14s} {len(grp)} sync point(s), latest reported duration="
                  f"{last['duration_s_reported']:.0f}s at {last['event_time']}"
                  f"{'  (counter reset at least once)' if resets else ''}")

    if not session_df.empty:
        print(f"\nDetected {len(session_df)} session(s):")
        for _, s in session_df.iterrows():
            print(f"  session {int(s['session_index'])}: {s['start']} -> {s['end']} "
                  f"({s['duration_sec']:.1f}s, {int(s['event_count'])} events, "
                  f"{int(s['unique_media'])} items, dwell={s['total_dwell_sec']:.1f}s)")

    print("\n" + "=" * 72)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ad-telemetry", help="Path to ad_telemetry.csv")
    ap.add_argument("--graphql", help="Path to graphql_engagement.csv")
    ap.add_argument("--full-bodies", help="Path to full_bodies.csv")
    ap.add_argument("--outdir", default=".", help="Directory to write summary CSVs into")
    ap.add_argument("--session-gap", type=float, default=300,
                     help="Seconds of inactivity that starts a new session (default 300)")
    args = ap.parse_args()

    if not any([args.ad_telemetry, args.graphql, args.full_bodies]):
        ap.error("pass at least one of --ad-telemetry, --graphql, --full-bodies")

    events = []
    screen_time_df = pd.DataFrame()

    if args.ad_telemetry:
        events.extend(load_ad_telemetry_events(args.ad_telemetry))
    if args.graphql:
        events.extend(load_graphql_action_events(args.graphql))
        screen_time_df = load_screen_time_intervals(args.graphql)
    if args.full_bodies:
        events.extend(load_seen_batches(args.full_bodies))

    timeline = build_timeline(events, args.session_gap)
    reel_df = build_reel_dwell_summary(timeline) if not timeline.empty else pd.DataFrame()
    session_df = build_session_summary(timeline) if not timeline.empty else pd.DataFrame()

    os.makedirs(args.outdir, exist_ok=True)

    if not timeline.empty:
        p = os.path.join(args.outdir, "behavioral_events.csv")
        timeline.to_csv(p, index=False)
        print(f"wrote {len(timeline)} rows -> {p}")
        taps = timeline["event_type"].value_counts().reset_index()
        taps.columns = ["event_type", "count"]
        p = os.path.join(args.outdir, "taps_summary.csv")
        taps.to_csv(p, index=False)
        print(f"wrote {len(taps)} rows -> {p}")
    if not reel_df.empty:
        p = os.path.join(args.outdir, "reel_dwell_summary.csv")
        reel_df.to_csv(p, index=False)
        print(f"wrote {len(reel_df)} rows -> {p}")
    if not session_df.empty:
        p = os.path.join(args.outdir, "session_summary.csv")
        session_df.to_csv(p, index=False)
        print(f"wrote {len(session_df)} rows -> {p}")
    if not screen_time_df.empty:
        p = os.path.join(args.outdir, "screen_time_intervals.csv")
        screen_time_df.to_csv(p, index=False)
        print(f"wrote {len(screen_time_df)} rows -> {p}")

    print()
    print_report(timeline, reel_df, session_df, screen_time_df)


if __name__ == "__main__":
    main()
