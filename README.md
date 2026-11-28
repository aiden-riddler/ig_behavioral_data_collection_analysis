# Instagram Traffic Analysis of Behavioral Data

Nov 19, 2026

## Overview

This documents a working pipeline for decrypting and analyzing an Android app's own HTTPS traffic on a personal device/account, for self-research into what behavioral data an app collects and sends. It was built and run end-to-end against the Instagram Android app; a replication attempt against TikTok is also documented, including where it broke.

The pipeline has four layers: (1) a rooted Android emulator, (2) Frida dynamic instrumentation to defeat the app's TLS certificate pinning, (3) mitmproxy as the man-in-the-middle HTTPS proxy, and (4) a set of Python scripts that decode Instagram's specific wire formats (Thrift, signed payloads, GraphQL, zstd/gzip compression) into structured, queryable data and a human-readable behavioral summary.

## Environment & Prerequisites

| Component | Used here |
| --- | --- |
| Host OS | Ubuntu |
| Emulator | Android Studio AVD Manager |
| Frida | 17.26.2 (CLI must match frida-server's version) |
| MITM proxy | mitmproxy / mitmdump / mitmweb |
| Unpinning scripts | httptoolkit/frida-interception-and-unpinning |
| Python | 3.x, with `mitmproxy`, `pandas`, `zstandard` installed |

The frida CLI version and the frida-server binary pushed to the device must match exactly, or `frida -U` will fail to attach.

## Step 1 — Emulator Setup

Android Studio offers two kinds of system image per device; only one of them is rootable:

| AVD image type | `tag.id` | `PlayStore.enabled` | Rootable? |
| --- | --- | --- | --- |
| Google APIs | `google_apis` | `false` | Yes |
| Google Play Store | `google_apis_playstore` | `true` | No (production-signed) |

Create (or pick) an AVD using the **Google APIs** image, not the Play Store image — the Play Store image is production-signed and cannot be rooted, which blocks everything downstream (CA cert injection, frida-server, SELinux permissive mode).

Once booted:

```bash
adb root
adb remount
```

If the emulator was started without a writable system partition, restart it with:

```bash
emulator -avd <avd_name> -writable-system
```

## Step 2 — Frida Setup

Install the Frida CLI on the host (match the version to frida-server exactly), then push the matching frida-server binary to the device and run it:

```bash
pip install frida-tools
frida --version                 # note the exact version, e.g. 17.26.2

# push a frida-server binary of the SAME version to the device
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
adb shell setenforce 0          # SELinux permissive
adb shell "nohup /data/local/tmp/frida-server > /dev/null 2>&1 &"
```

Verify the device is visible and processes are enumerable:

```bash
frida-ps -U
```

**Known issue — frida-server does not persist across reboots.** `/data/local/tmp` on this emulator image does not survive an `adb reboot`. After every reboot, re-push and re-start frida-server before continuing. Using `nohup ... &` (rather than a bare `&` in a one-shot `adb shell` command) is more reliable for keeping it backgrounded.

## Step 3 — mitmproxy & System CA Certificate

Install mitmproxy on the host and run it once to generate its CA certificate (`~/.mitmproxy/mitmproxy-ca-cert.pem` by default).

The certificate must be installed into the **system** trust store (not just the user store), using Android's `subject_hash_old` naming convention:

```bash
openssl x509 -inform PEM -subject_hash_old -in mitmproxy-ca-cert.pem | head -1
# e.g. output: c8750f0d

adb push mitmproxy-ca-cert.pem /system/etc/security/cacerts/c8750f0d.0
adb shell chmod 644 /system/etc/security/cacerts/c8750f0d.0
adb reboot
```

Re-push and restart frida-server after this reboot (see Step 2).

## Step 4 — SSL Pinning Bypass

Clone the [httptoolkit/frida-interception-and-unpinning](https://github.com/httptoolkit/frida-interception-and-unpinning) script suite. Spawn the target app under Frida with the full script chain (note: `native-connect-hook.js` and `native-tls-hook.js` sit at the repo root; the rest are under `android/`):

```bash
frida -U \
  -l config.js \
  -l native-connect-hook.js \
  -l native-tls-hook.js \
  -l android/android-proxy-override.js \
  -l android/android-system-certificate-injection.js \
  -l android/android-certificate-unpinning.js \
  -l android/android-certificate-unpinning-fallback.js \
  -f com.instagram.android
```

### The Instagram-specific snag

The generic scripts patch standard Android TLS paths (OkHttp, TrustManager) and even include a fallback patch for Meta's Proxygen pinning. But Instagram's traffic still threw a second, unrecognized error:

```
[ ] Unrecognized TLS error - this must be patched manually
Thrown by com.facebook.mobilenetwork.internal.certificateverifier.CertificateVerifier->verify
```

This class is Instagram's own custom native certificate verifier, sitting on top of its Proxygen-based networking stack, and isn't covered by the generic scripts. It required a custom Frida Java hook (`instagram-custom-unpin.js`) that patches every overload of `verify` to return cleanly instead of throwing:

```javascript
Java.perform(function () {
  var CertificateVerifier = Java.use(
    'com.facebook.mobilenetwork.internal.certificateverifier.CertificateVerifier'
  );
  CertificateVerifier.verify.overloads.forEach(function (overload) {
    overload.implementation = function () {
      // return cleanly without calling the original — skips the pin check
      console.log('[+] Patched CertificateVerifier.verify (bypassed)');
    };
  });
});
```

If this throws a `ClassCastException`, the overload's actual argument/return types differ from what's assumed — dump the method signature first and adjust the stub's return value accordingly. Add this script to the same `-l` chain above. Once loaded, Instagram traffic decrypted cleanly in mitmweb.

## Step 5 — Capturing Traffic

With the app still running under Frida (pinning bypassed), start mitmdump to both record a lossless raw capture and, optionally, decode structured fields live:

```bash
mitmdump -s ig_capture_analyze.py -w capture.mitm
```

- `-w capture.mitm` writes every flow, raw, to a file you can replay or re-analyze later — this file is never mutated by the decoding step.
- `-s ig_capture_analyze.py` is an optional live addon that writes structured decoded fields (friendly names, decoded auth tokens, etc.) into a SQLite database *as traffic flows through*, without touching the raw capture.

If port 8080 is already bound (e.g. a leftover `mitmweb` process), either kill the old process (`pgrep -af mitm`, then `kill <pid>`) or pass `--listen-port 8081` to mitmdump and update the emulator's proxy override to match.

Use the app normally for the duration of the research session, then stop mitmdump. `capture.mitm` is the durable artifact everything downstream reads from.

## Step 6 — Offline Analysis Pipeline

Run these in order against `capture.mitm`. Each is a standalone script, built specifically for Instagram's wire formats (Thrift `cmsg` blobs, `x-meta-zca` device-attestation headers, `IGT` bearer tokens, Meta's `signed_body` ad format, zstd/gzip-compressed response bodies).

| # | Script | Input | Output |
| --- | --- | --- | --- |
| 1 | `ig_deep_analysis.py` | `capture.mitm` | `full_bodies.csv`, `ad_telemetry.csv`, `graphql_engagement.csv` |
| 2 | `ig_behavioral_summary.py` | `ad_telemetry.csv` | `behavioral_events.csv`, `session_summary.csv`, `interaction_summary.csv` |
| 3 | `ig_general_behavior_summary.py` | all three CSVs from step 1 | `behavioral_events.csv`, `reel_dwell_summary.csv`, `screen_time_intervals.csv`, `session_summary.csv`, `taps_summary.csv` |

```bash
pip install mitmproxy zstandard pandas

python3 ig_deep_analysis.py capture.mitm --outdir ./analysis

python3 ig_general_behavior_summary.py \
  --ad-telemetry ./analysis/ad_telemetry.csv \
  --graphql ./analysis/graphql_engagement.csv \
  --full-bodies ./analysis/full_bodies.csv \
  --outdir ./analysis/behavior
```

`ig_behavioral_summary.py` (ad-telemetry-only) is superseded by `ig_general_behavior_summary.py`, which combines all three sources; it's kept for a narrower, ads-focused view if that's all that's needed.

**Known issue (fixed):** an early version of `ig_deep_analysis.py` read response bodies via mitmproxy's raw (pre-decompression) bytes. Instagram compresses most responses with **Zstandard** (magic bytes `28 B5 2F FD`), which this missed, mislabeling \~17% of responses as unreadable binary. The fix detects compression by magic bytes (not just the `content-encoding` header, which isn't always reliable) and decompresses with `zstandard`/`gzip`/`brotli` as needed before decoding.

## Step 7 — Deeper Decoding: Host/SNI Audit & Pigeon/Thrift Analytics

A follow-up pass went past the JSON/GraphQL layer of the rooted capture (`capture.mitm` from Step 5) to settle two open questions: which hosts actually receive traffic, and whether any raw motor/sensor-level signals (touch coordinates, swipe kinematics) are transmitted at all.

**Host/SNI audit.** A small script (`host_audit.py`) walks the capture with `mitmproxy.io.FlowReader`, tallies every distinct request host, and flags anything outside a known-Meta domain suffix list:

```python
from mitmproxy.io import FlowReader
# ...iterate flow.request.pretty_host, classify against known Meta suffixes
```

Result: of \~19 distinct hosts contacted in a 47-minute session, only 2 were non-Meta — `play.googleapis.com` (`/log/batch`, Google Play Services' own protobuf logging, not Instagram's) and `www.gstatic.com` (a static resource fetch). Every behavioral-data endpoint goes to Meta-owned infrastructure (`instagram.com`, `fbcdn.net`, `cdninstagram.com`, `facebook.com` and subdomains) — including oddly-named hosts like `<uuid>-netseer-ipaddr-assoc.*.fbcdn.net`, which turned out to be Meta's own CDN network-location probing (NetSeer tech), not a third party.

**Body format inventory.** A second script (`body_inventory.py`) decompresses each distinct `(host, path)` request body (following `Content-Encoding`) and classifies it as JSON, form-urlencoded, or binary/unknown. The highest-volume unknown endpoint, `graph.instagram.com/pigeon_nest` (128 requests in one session — the single busiest endpoint observed), turned out to be a `multipart/form-data` upload with a field named `cmsg` containing a **gzip-compressed Thrift Compact Protocol payload** (the multipart body itself declares `thrift_protocol=compact`).

**Schema-less Thrift Compact Protocol decoder.** With no official `.thrift` IDL available, a generic recursive decoder (`thrift_compact_dump.py` / `find_pigeon_events.py`) was written from the Compact Protocol wire-format spec directly: field-id-delta headers, zigzag varints for signed integers, length-prefixed binary/string fields, and recursive list/set/map/struct containers. Decoding batches of `cmsg` payloads surfaces a stream of named analytics event records, each shaped like:

```
{ name: <event name string>, weight: <double>, count: <int>,
  payload: <JSON string — the actual event-specific data>,
  session_id: <int>, ts_ms: <int>, event_uuid: <string> }
```

**Finding: Tier 3 (motor/sensor) signals are present.** Among the decoded event names, `instagram_organic_gesture` (36 instances in one session, all from the Reels/Clips viewer) carries genuine raw touch geometry and swipe kinematics in its JSON payload:

```json
{"type":"swipe_up","start_x_position":241.89,"start_y_position":390.07,
 "end_x_position":271.98,"end_y_position":523.77,
 "x_velocity":-20.16,"y_velocity":127.84,
 "screen_width":411.43,"screen_height":866.29,
 "is_long_pressed":false,"press_to_swipe_duration_sec":null, ...}
```

This is not a categorical label (as with the `req.gesture` field in ad\_telemetry, which only ever carries a string like `swipe_up`) — it is the actual start/end touch coordinates and the velocity vector of the swipe, plus device screen dimensions. This is the clearest evidence found in this study that Instagram's telemetry reaches below interpreted UI actions into near-raw motor input.

Two other event names that looked promising from their names alone were checked and ruled out:

- **`ig_press_location_event`** (3 instances) — despite the name, this is a *network/CDN location probe* (`target_hostname_v4/v6`, `client_public_ipv4`, `server_ipv4`), not a touch-press location.
- **`instagram_clips_swipe_forward` / `instagram_clips_viewer_swipe_forward`** (84 instances combined) — navigation-only metadata (which media index was swiped to); no coordinates.

**Caveats on this finding**: the Thrift decoder is schema-less (field names above come from the embedded JSON payload, not from Thrift field names, which are numeric-only); only swipe/tap gestures in the Reels/Clips viewer were confirmed — other gesture types, other screens, and other possible motor/sensor channels (pinch-zoom, accelerometer/gyroscope, keystroke dynamics) remain unconfirmed either way; and this was all from the one \~47-minute session described in Results Summary below.

## Step 8 — Non-Rooted Replication (objection patchapk)

A separate effort replicated the same capture on a **non-rooted** emulator, using APK patching instead of a system-level Frida daemon — useful for anyone without a rootable AVD, or testing against a production device posture.

**Pipeline**: `objection patchapk --source <apk> --network-security-config --enable-debug` decodes the APK with `apktool`, injects a Frida Gadget (`libfrida-gadget.so`) plus a `loadLibrary` call into the main activity's smali, adds a permissive `network_security_config.xml` so the patched app trusts a user-installed CA cert (rather than requiring system cert injection), rebuilds, zipaligns, and signs.

**Bug 1 — apktool's rebuild step silently OOMs, and objection doesn't check for it.** `apktool`'s dex-rebuild step parallelizes across each `classes*.dex` file via a thread pool; for a large app (Instagram has many dex files), concurrent rebuild jobs collectively exceed any single JVM heap size, regardless of how high `-Xmx` is set (observed OOM at 8GB, 24GB+12GB swap, each time at a different internal `dexlib2` allocation site — the signature of many parallel jobs exhausting a shared heap, not one job needing more memory). Critically, `objection` prints `"Built new APK with injected loadLibrary and frida-gadget"` and proceeds to sign and output a final APK **even after this OOM** — every build produced this way is silently corrupted.

**Fix**: force the dex rebuild to run serially. `objection`'s CLI has no pass-through flag for `apktool`'s `-j` (jobs) option, so the fix is to edit the `apktool` launcher script itself (`/usr/local/bin/apktool`, a thin wrapper invoking `java -jar apktool.jar "$@"`) to always append `-j 1` when the subcommand is `b`/`build` or `d`/`decode`. While editing it, also note: the script **hardcodes `-Xmx1024M`**, which — due to how the JVM resolves repeated `-Xmx` flags when `JAVA_TOOL_OPTIONS` is also set — silently overrides any higher heap set via that environment variable. Set the real heap ceiling directly in the script instead of relying on the env var.

**Bug 2 — multi-arch "universal" APKs corrupt Meta's SoLoader native-lib loading on rebuild.** A merged/universal source APK (bundling `arm64-v8a` and `x86_64` variants of the same library side by side) produced a patched build that installed and launched, but crashed immediately with `UnsatisfiedLinkError: ... libsuperpack-jni.so is for EM_AARCH64 instead of EM_X86_64` — Meta's custom native-library delivery system ("SoLoader", via `BackupSoSource`/`ExtractFromZipSoSource`) picked the wrong architecture's blob after `apktool` repacked the zip, even though the standard `lib/x86_64/` directory was untouched and correct.

**Fix**: download an architecture-specific `.apkm` bundle from APKMirror (just a zip containing `base.apk` plus per-density/locale `split_config.*.apk` files — no separate per-ABI split in this case, meaning `base.apk` itself was single-arch x86\_64, confirmed via `unzip -l base.apk | grep -i superpack` showing only one `x86_64` entry, no `arm64-v8a`). Patch **only** `base.apk` with `objection` (it has no native libs to corrupt), leave the other split(s) completely untouched, then install together:

```bash
objection patchapk --source base.apk --network-security-config --enable-debug
# sign both with the same debug key (objection's own key only covers base.apk)
apksigner sign --ks debug.keystore --out base.final.apk base.objection.apk
apksigner sign --ks debug.keystore --out split_config.xxhdpi.final.apk split_config.xxhdpi.apk
adb install-multiple base.final.apk split_config.xxhdpi.final.apk
```

With both fixes in place, the patched app installs and launches cleanly. The remaining steps (proxy via `adb shell settings put global http_proxy <host-ip>:<port>`, installing the mitmproxy CA cert as a **user** cert rather than a system cert, and attaching with `frida -U Gadget -l ...` — note: no `-f`, no `-n <package>`; the embedded Gadget is attached by the literal name `Gadget`, not the app's package name) mirror Steps 3–5 above, adapted for the non-root trust model.

## Results Summary

One research session was captured: **46.8 minutes** of wall-clock time (07:26–08:13 UTC), with one real continuous **active-use session of \~21.7 minutes** (07:51–08:13). 996+ HTTP flows were captured across \~15 distinct hosts, dominated by CDN media (fbcdn, cdninstagram) and the `i.instagram.com` / `graph.instagram.com` API hosts.

### Device & session telemetry sent on nearly every request

- An `x-meta-zca` header (base64 JSON) carrying Google Play Integrity status (`PLAY_INTEGRITY_DISABLED_BY_CONFIG`), ADB/USB-debug flags, and battery state — present on 985/996 flows.
- The `IGT` bearer auth token, decodable to `ds_user_id` and `sessionid`.
- A `pigeon_nest` analytics channel sending gzip-compressed Apache Thrift payloads (schema unknown; structure partially recoverable).

### Ad targeting & bidding (from `ad_telemetry.csv`)

Every ad-slot request carries \~77 behavioral signal fields (dwell time, taps, device/context state, nav history) — this is Instagram's general engagement telemetry, not ad-exclusive. Of 17 ad requests in the session, 4 returned actual ads (11 ad-item rows, since one response can carry several candidates):

| Advertiser | eCPM bid | eCPM price paid | Predicted CTR | Predicted CVR | User's assessed value |
| --- | --- | --- | --- | --- | --- |
| HFM | $1,122.75 | — | — | — | — |
| IT-Park | $351.32 | $256.00 | 1.58% | 0.11% | $83.40 |
| Igor Tulchinsky (×3) | $287.92 | — | — | — | — |
| MSM Grad | $241.02 | $227.24 | 1.46% | 0.19% | $83.40 |
| HFM | $539.68 | — | — | — | — |
| Cloudvisor | $160.61 | $99.18 | 0.69% | 0.001% | $83.40 |
| UNICAF | $222.23 | — | — | — | — |
| Britam | $137.55 | $125.00 | 1.19% | 0.04% | $134.77 |
| IMerit Inc | $152.80 | — | — | — | — |

The "user's assessed value" ($83–135) is Meta's internal per-impression valuation and changed between sessions, suggesting it's recomputed from recent behavior rather than fixed.

### GraphQL traffic, by category (112 calls)

| Category | Count | Examples |
| --- | --- | --- |
| Direct messages | 37 | Thread/presence/typing queries (surface activity, not message content) |
| Monetization | 21 | `QuickPromotionSurfaceQueryV3` (in-app upsell checks) |
| Engagement instrumentation | 20 | `ScreenTimeSyncV3Mutation`, `LogInboxTrayItemImpression` |
| Other | 20 | Privacy-flow triggers, badge counts |
| Experimentation | 14 | A/B assignment queries, Bloks app roots |

### Instagram's own official screen-time measurement

`ScreenTimeSyncV3Mutation` carries the exact numbers that power Instagram's own "Your Activity → Time Spent" screen, synced to Meta every few minutes, split by tag:

- **FOREGROUND**: reached 1,200s (20 min) cumulative by the last sync point in the session (counter resets at least once — read the latest value before a reset, don't sum across resets).
- **MESSAGING**: synced in much smaller increments, consistent with brief DM visits.

### Reel/post dwell time (44 distinct items measured)

Total measured dwell: 2,572 seconds. One item accumulated 1,561.8s across 2 views — very likely left playing/backgrounded rather than actively watched; the next-highest was 251s, then a steep drop to the 20–50s range typical of normal scrolling.

### Taps / gestures (113 discrete events across sources)

3 likes, 3 app-level shares + 3 DM-shares, 1 comment, 8 gestures (5 swipe-up, 2 auto-advance, 1 close), 2 inbox-tray impressions, 3 DM-items-seen, plus 32 reels batch-marked "seen" via `write_seen_state`.

### Motor/sensor signals (Tier 3) — `instagram_organic_gesture`

See Step 7 above for the full discovery path. In short: a deeper decode of the Pigeon analytics pipeline (Thrift Compact Protocol, nested inside gzip-compressed multipart uploads to `pigeon_nest`) surfaced an event, `instagram_organic_gesture`, that carries raw touch coordinates and swipe velocity (`start_x_position`, `start_y_position`, `end_x_position`, `end_y_position`, `x_velocity`, `y_velocity`, screen dimensions, long-press flag) — not just a categorical gesture-type string. This confirms genuine Tier 3 (motor/sensor-level) data transmission, at least for swipe/tap gestures in the Reels/Clips viewer context.

### Time-between-events

Median gap between consecutive behavioral events: \~4–12 seconds; highly bursty (mean 25–40s, max \~1,500s), consistent with scroll-pause-scroll usage rather than steady, even pacing.

## TikTok Replication Attempt

The same pipeline was pointed at a sideloaded TikTok APK (`com.zhiliaoapp.musically.go`, the "TikTok Lite" build) on the same rooted emulator, reusing the existing cert/root setup. It did not work.

**Failure:** spawning the app under the full native + Java unpinning script chain crashed the process immediately:

```
vendor/unbundled_google/libs/ndk_translation/runtime/host_call_frame_arm.cc:41: CHECK failed
Process crashed: Trace/BPT trap (SIGABRT)
```

**Root cause:** this AVD runs an x86 system image. `com.zhiliaoapp.musically.go` ships ARM-only native libraries, which Android runs through its ARM-to-x86 binary translator. Frida's native-level hooks (`native-connect-hook.js`, `native-tls-hook.js`) patch instruction prologues inside native code at load time, and that patching collides with the translator's own call-frame bookkeeping — a known failure mode when combining Frida's native hooking with x86-emulated ARM apps. This is unrelated to certificate pinning itself.

**Suggested next steps (untried as of this writing):**

1. Retry with only the Java-level unpinning scripts (drop `native-connect-hook.js` / `native-tls-hook.js`) — some apps don't need native-level interception at all if they use a conventional OkHttp/TrustManager path.
2. If native hooks are required, try attaching *after* the app has fully launched (`frida -U -n <pkg>`) rather than spawning with `-f`, so the native libraries finish loading before Frida patches them.
3. Create a second AVD using an **arm64-v8a** system image instead of x86. This runs slower (software-emulated ARM64 on an x86 host) but avoids the translation layer entirely, which removes this class of crash. The rest of the pipeline (rooting, CA cert injection, unpinning, mitmproxy) is unchanged.
4. If traffic does start flowing, TikTok's wire format will need its own reverse-engineering pass (likely different signing headers and encodings from Instagram's Thrift/signed\_body scheme) before a `ig_deep_analysis.py`-equivalent decoder can be built for it.

## Limitations & Caveats

- **Thrift `cmsg` decoding is schema-less.** No official `.thrift` IDL was available, so the decoder recovers raw field structure (`f1`, `f9`, …) rather than real field names — useful for spotting what's populated, not for authoritative labeling of every value.
- **Ad/GraphQL detection is heuristic**, matched against patterns observed in this specific capture (endpoint paths, `x-fb-request-analytics-tags`, friendly-name keyword lists). A capture with different traffic shapes may need the detection rules adjusted; nothing is silently dropped — unmatched rows still appear in `full_bodies.csv`.
- **Screen-time counters reset unpredictably** (visible as negative deltas in `screen_time_intervals.csv`). Treat each stretch between resets independently; don't sum across a reset.
- **This reflects one \~47-minute session** from one account. Ad bidding figures, behavioral signal values, and category distributions will vary across sessions, time of day, and account history — they shouldn't be read as fixed/representative numbers for Instagram generally.
- **Rooting and pinning bypass only works on a Google APIs (non–Play Store) AVD image.** This entire methodology is for research on one's own device/account; it does not apply to a production-signed retail device without an unlocked bootloader.

* **Thrift decoding is schema-less**: no official `.thrift` IDL was available; the decoder relies on Compact Protocol wire-format structure plus an embedded JSON payload string for field names. A field not yet recognized as meaningful could still be misread or missed.
* **Tier 3 coverage is partial**: the confirmed motor/sensor finding (`instagram_organic_gesture`) covers swipe/tap gestures in the Reels/Clips viewer only; other gesture types, other screens, and other possible motor/sensor channels (pinch-zoom, accelerometer/gyroscope, keystroke dynamics) remain unconfirmed either way.
* **`objection patchapk` builds are not self-verifying**: it reports success and signs an output APK even when its internal `apktool` rebuild step throws an OutOfMemoryError partway through — always verify a patched build's integrity (e.g. `unzip -l ... | grep -i gadget` and `grep -i superpack`) before trusting it, not just its exit message.
