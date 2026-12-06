#!/usr/bin/env python3
"""
flowdroid_eval.py  -  whole FlowDroid-on-Flutter experiment in one tool.

  py flowdroid_eval.py inventory   scan every APK, verify Flutter, collect evidence
  py flowdroid_eval.py run         run FlowDroid on the verified Flutter APKs (resumable)
  py flowdroid_eval.py analyze     tables + figures + evaluation_report.txt + index.html
  py flowdroid_eval.py all         inventory -> run -> analyze          (default)

  --limit N     only use the first N Flutter APKs (use --limit 3 to test the setup first)
  --workers N   parallel FlowDroid runs (default from CONFIG)

Everything is written into  <thesis folder>\\flowdroid_full\\  (see 00_README.txt there).
Needs:  pip install pandas matplotlib      (optional: pip install androguard)

Version 2 (corrected configuration):
  - uses FlowDroid's full default SourcesAndSinks list (SourcesAndSinks_full.txt), not the 4-source file
  - merges all DEX files (-d / --mergedexfiles), so classes2.dex, classes3.dex ... are analysed too
  - runs FlowDroid with ARSCFileParser.STRICT_MODE = false, so resources.arsc format violations
    ("res1 is not zero") are logged instead of aborting the run (apps affected are flagged per row)
  - "No sources found" is counted as 0 sources (was blank before)
  - writes to a new folder and never reuses runs made with the old 4-source configuration
"""
import argparse, csv, hashlib, json, math, os, platform, random, re, shutil, subprocess, sys
import threading, time, unicodedata, zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

# =============================== CONFIG ===============================
BASE = Path(os.environ.get("THESIS_BASE", r"C:\Users\HP\Documents\Privacy_Detection_Research Thesis"))
APK_DIR = BASE / "Datasets" / "New app for testing" / "501 Flutter apps confirmed"  # your Flutter APKs
BASELINE_DIR = BASE / "Datasets" / "native_baseline_disabled"                  # OPTIONAL: native Java/Kotlin APKs (control group)
OUT = BASE / "flowdroid_full"                                         # everything is generated here (new folder)
INV_SEED = BASE / "flowdroid" / "01_dataset" / "inventory.csv"        # earlier inventory, copied so no rescan is needed
FLOWDROID_JAR = BASE / "Tools" / "soot-infoflow-cmd-2.13.0-jar-with-dependencies.jar"
PLATFORMS = BASE / "Tools" / "android-platforms" / "android-platforms-master"
SOURCES_SINKS = BASE / "Tools" / "SourcesAndSinks_full.txt"           # FlowDroid's full default list (v2.13 repo)
# -d  = --mergedexfiles: analyse every classesN.dex, not only classes.dex
# -ct = callback collection timeout, -dt = data-flow (taint) timeout, -rt = result/path timeout, all in seconds.
#       When one is hit FlowDroid stops cleanly and still reports the leaks found so far (flagged per row),
#       instead of being killed by TIMEOUT_SEC with no result at all.
# -pr NONE = report source-sink pairs without rebuilding the full path of each leak; path rebuilding
#       can hang after the data-flow timeout, and the source, sink and leak count are all the study needs.
FLOWDROID_EXTRA_ARGS = ["-d", "-ct", "120", "-dt", "300", "-rt", "60", "-pr", "NONE"]
ARSC_NON_STRICT = True         # log resources.arsc format violations instead of aborting (see NoStrictFlowDroid)
OLD_RESULTS_DIR = None         # do NOT reuse runs made with the old 4-source / single-DEX configuration
SITE_LIST_TXT = BASE / "Datasets" / "site_list.txt"                   # OPTIONAL: text copied from the FlutterHunt page
SHA_PKG_CSVS = [BASE / "Datasets" / "New app for testing" / "matched_apps.csv",
                BASE / "Datasets" / "New app for testing" / "matched_apps_fallback.csv"]  # sha256 -> package
# Fill these in with the real numbers for how the 501 apps were selected (leave None to omit them).
CANDIDATES_LISTED = None       # packages in the candidate list you started from
MATCHED_IN_ANDROZOO = None     # of those, found in AndroZoo
DATASET_SOURCE_NOTE = "FILL IN: where the candidate package list came from and which script downloaded the APKs"
WORKERS = 2                    # parallel FlowDroid runs (each can use a lot of RAM)
HEAP = "-Xmx4g"
TIMEOUT_SEC = 900              # hard safety limit per app (15 min); FlowDroid's own timeouts above normally end runs sooner
MANUAL_SAMPLE_SIZE = 30
SEED = 42
# ======================================================================

D_DATA, D_LOGS, D_XML = OUT / "01_dataset", OUT / "02_flowdroid_raw" / "logs", OUT / "02_flowdroid_raw" / "xml"
D_RES, D_FIG, D_REP = OUT / "03_results", OUT / "04_figures", OUT / "05_report"
INV_CSV, RUNS_CSV = D_DATA / "inventory.csv", D_RES / "flowdroid_runs.csv"

PERM_GROUPS = {
    "location": ["ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"],
    "contacts": ["READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS"],
    "phone": ["READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "READ_CALL_LOG", "ANSWER_PHONE_CALLS"],
    "sms": ["READ_SMS", "RECEIVE_SMS", "SEND_SMS"],
    "camera": ["CAMERA"],
    "microphone": ["RECORD_AUDIO"],
    "storage": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
                "READ_MEDIA_AUDIO", "MANAGE_EXTERNAL_STORAGE"],
    "calendar": ["READ_CALENDAR", "WRITE_CALENDAR"],
    "body_sensors": ["BODY_SENSORS", "ACTIVITY_RECOGNITION"],
    "bluetooth_wifi": ["BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "ACCESS_WIFI_STATE", "NEARBY_WIFI_DEVICES"],
}
DART_PRIVACY_PKGS = {
    "location": ["geolocator", "location", "background_locator_2", "flutter_background_geolocation", "geocoding"],
    "device_id": ["device_info_plus", "device_info", "platform_device_id", "flutter_udid", "android_id",
                  "unique_identifier", "advertising_id", "flutter_advertising_id"],
    "contacts": ["contacts_service", "flutter_contacts", "fast_contacts"],
    "camera_media": ["camera", "image_picker", "photo_manager", "mobile_scanner", "qr_code_scanner"],
    "microphone": ["record", "speech_to_text", "flutter_sound"],
    "phone_sms": ["telephony", "flutter_sms", "sms_advanced", "call_log", "flutter_phone_direct_caller"],
    "calendar": ["device_calendar"],
    "biometrics": ["local_auth"],
    "network_info": ["network_info_plus", "connectivity_plus", "wifi_info_flutter"],
    "analytics_tracking": ["firebase_analytics", "firebase_crashlytics", "firebase_performance", "sentry_flutter",
                           "sentry", "mixpanel_flutter", "amplitude_flutter", "appsflyer_sdk", "adjust_sdk",
                           "facebook_app_events", "segment_analytics", "posthog_flutter", "clevertap_plugin",
                           "flutter_branch_sdk", "singular_flutter_sdk", "matomo_tracker"],
    "ads": ["google_mobile_ads", "unity_ads_plugin", "applovin_max", "facebook_audience_network",
            "admob_flutter", "startapp_sdk"],
    "push_messaging": ["firebase_messaging", "onesignal_flutter"],
}
PKG2CAT = {p: c for c, ps in DART_PRIVACY_PKGS.items() for p in ps}
DEX_MARKERS = {   # sensitive Android APIs referenced in the Java/Kotlin side (DEX string pool)
    "api_location": b"Landroid/location/LocationManager;",
    "api_fused_location": b"Lcom/google/android/gms/location/",
    "api_telephony": b"Landroid/telephony/TelephonyManager;",
    "api_contacts": b"Landroid/provider/ContactsContract",
    "api_camera": b"Landroid/hardware/camera2/",
    "api_android_id": b"Landroid/provider/Settings$Secure;",
    "api_sms": b"Landroid/telephony/SmsManager;",
    "api_accounts": b"Landroid/accounts/AccountManager;",
    "api_microphone": b"Landroid/media/AudioRecord;",
    "api_wifi": b"Landroid/net/wifi/WifiManager;",
    "net_http": b"Ljava/net/HttpURLConnection;",
    "net_okhttp": b"Lokhttp3/OkHttpClient;",
    "flutter_methodchannel": b"Lio/flutter/plugin/common/MethodChannel;",
    "flutter_embedding": b"Lio/flutter/embedding/engine/FlutterEngine;",
    "flutter_v1": b"Lio/flutter/view/FlutterView;",
    "flutter_handler": b"setMethodCallHandler",
}
SOURCE_CATS = [("TelephonyManager", "phone_identifier"), ("LocationManager", "location"), ("android.location", "location"),
               ("ContactsContract", "contacts"), ("Settings$Secure", "android_id"), ("AccountManager", "accounts"),
               ("WifiInfo", "network_info"), ("WifiManager", "network_info"), ("Camera", "camera"),
               ("AudioRecord", "microphone"), ("Build", "device_info")]
SINK_CATS = [("android.util.Log", "log"), ("java.net", "network"), ("okhttp", "network"), ("HttpURLConnection", "network"),
             ("SharedPreferences", "storage"), ("SmsManager", "sms"), ("java.io", "file"), ("Intent", "intent"),
             ("ContentResolver", "content_provider")]


# Compiled (Java 8 bytecode) from this source, so no Java compiler is needed on your PC:
#   public class NoStrictFlowDroid { public static void main(String[] args) throws Exception {
#     Class.forName("soot.jimple.infoflow.android.resources.ARSCFileParser").getField("STRICT_MODE").setBoolean(null, false);
#     Class.forName("soot.jimple.infoflow.cmd.MainClass").getMethod("main", String[].class).invoke(null, (Object) args); } }
NOSTRICT_CLASS_B64 = "yv66vgAAADQAQwoAAgADBwAEDAAFAAYBABBqYXZhL2xhbmcvT2JqZWN0AQAGPGluaXQ+AQADKClWCAAIAQA1c29vdC5qaW1wbGUuaW5mb2Zsb3cuYW5kcm9pZC5yZXNvdXJjZXMuQVJTQ0ZpbGVQYXJzZXIKAAoACwcADAwADQAOAQAPamF2YS9sYW5nL0NsYXNzAQAHZm9yTmFtZQEAJShMamF2YS9sYW5nL1N0cmluZzspTGphdmEvbGFuZy9DbGFzczsIABABAAtTVFJJQ1RfTU9ERQoACgASDAATABQBAAhnZXRGaWVsZAEALShMamF2YS9sYW5nL1N0cmluZzspTGphdmEvbGFuZy9yZWZsZWN0L0ZpZWxkOwoAFgAXBwAYDAAZABoBABdqYXZhL2xhbmcvcmVmbGVjdC9GaWVsZAEACnNldEJvb2xlYW4BABYoTGphdmEvbGFuZy9PYmplY3Q7WilWCQAcAB0HAB4MAB8AIAEAEGphdmEvbGFuZy9TeXN0ZW0BAANvdXQBABVMamF2YS9pby9QcmludFN0cmVhbTsIACIBADZbTm9TdHJpY3RGbG93RHJvaWRdIEFSU0NGaWxlUGFyc2VyLlNUUklDVF9NT0RFID0gZmFsc2UKACQAJQcAJgwAJwAoAQATamF2YS9pby9QcmludFN0cmVhbQEAB3ByaW50bG4BABUoTGphdmEvbGFuZy9TdHJpbmc7KVYIACoBACJzb290LmppbXBsZS5pbmZvZmxvdy5jbWQuTWFpbkNsYXNzCAAsAQAEbWFpbgcALgEAE1tMamF2YS9sYW5nL1N0cmluZzsKAAoAMAwAMQAyAQAJZ2V0TWV0aG9kAQBAKExqYXZhL2xhbmcvU3RyaW5nO1tMamF2YS9sYW5nL0NsYXNzOylMamF2YS9sYW5nL3JlZmxlY3QvTWV0aG9kOwoANAA1BwA2DAA3ADgBABhqYXZhL2xhbmcvcmVmbGVjdC9NZXRob2QBAAZpbnZva2UBADkoTGphdmEvbGFuZy9PYmplY3Q7W0xqYXZhL2xhbmcvT2JqZWN0OylMamF2YS9sYW5nL09iamVjdDsHADoBABFOb1N0cmljdEZsb3dEcm9pZAEABENvZGUBAA9MaW5lTnVtYmVyVGFibGUBABYoW0xqYXZhL2xhbmcvU3RyaW5nOylWAQAKRXhjZXB0aW9ucwcAQAEAE2phdmEvbGFuZy9FeGNlcHRpb24BAApTb3VyY2VGaWxlAQAWTm9TdHJpY3RGbG93RHJvaWQuamF2YQAhADkAAgAAAAAAAgABAAUABgABADsAAAAdAAEAAQAAAAUqtwABsQAAAAEAPAAAAAYAAQAAAAMACQAsAD0AAgA7AAAAaAAGAAMAAAA8Ege4AAlMKxIPtgARAQO2ABWyABsSIbYAIxIpuAAJTSwSKwS9AApZAxItU7YALwEEvQACWQMqU7YAM1exAAAAAQA8AAAAGgAGAAAABQAGAAYAEQAHABkACAAfAAkAOwAKAD4AAAAEAAEAPwABAEEAAAACAEI="
D_TOOLS = OUT / "tools"


# ------------------------------------------------------------ helpers
def mkdirs():
    for d in (D_DATA, D_LOGS, D_XML, D_RES, D_FIG, D_REP, D_TOOLS):
        d.mkdir(parents=True, exist_ok=True)


RESULT_GRACE_SEC = 90   # after "Found N leaks" is printed, give FlowDroid this long to write the XML and exit


def run_flowdroid(cmd, log):
    """Run FlowDroid, writing output to log. Returns (timed_out, killed_after_result).
    Kills the process if it is still alive RESULT_GRACE_SEC after printing its result
    (some runs hang on exit), or after TIMEOUT_SEC in any case."""
    done_re = re.compile(rb"Found \d+ leaks")
    t0, t_result, pos, tail = time.time(), None, 0, b""
    with open(log, "wb") as lf:
        proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            time.sleep(3)
            if t_result is None:
                with open(log, "rb") as rf:
                    rf.seek(pos)
                    chunk = rf.read()
                pos += len(chunk)
                if done_re.search(tail + chunk):
                    t_result = time.time()
                tail = chunk[-200:]
            now = time.time()
            if t_result is not None and now - t_result > RESULT_GRACE_SEC:
                proc.kill(); proc.wait()
                return False, True
            if now - t0 > TIMEOUT_SEC:
                proc.kill(); proc.wait()
                return t_result is None, t_result is not None
    return False, False


def flowdroid_cmd(apk, xml):
    """java command for one app: full source list, merged DEX, optional non-strict resource parsing."""
    args = ["-a", str(apk), "-p", str(PLATFORMS), "-s", str(SOURCES_SINKS), "-o", str(xml), *FLOWDROID_EXTRA_ARGS]
    if ARSC_NON_STRICT:
        cls = D_TOOLS / "NoStrictFlowDroid.class"
        if not cls.exists():
            import base64
            cls.write_bytes(base64.b64decode(NOSTRICT_CLASS_B64))
        cp = os.pathsep.join([str(D_TOOLS), str(FLOWDROID_JAR)])
        return ["java", HEAP, "-cp", cp, "NoStrictFlowDroid", *args]
    return ["java", HEAP, "-jar", str(FLOWDROID_JAR), *args]


def read_csv(path):
    if not Path(path).exists():
        return []
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def is_dup_name(stem):
    return re.search(r" \(\d+\)$", stem) is not None


def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    a = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)
    return (c - a) / d, (c + a) / d


def P(k, n):
    """'k/n (xx.x%, 95% CI a-b%)'"""
    if n == 0:
        return "0/0 (n/a)"
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100 * k / n:.1f}%, 95% CI {100 * lo:.1f}-{100 * hi:.1f}%)"


def categorize(text, table, default):
    for key, cat in table:
        if key in text:
            return cat
    return default


def name_script(s):
    counts = Counter()
    keys = [("LATIN", "Latin"), ("CYRILLIC", "Cyrillic"), ("ARABIC", "Arabic"), ("HANGUL", "Korean"),
            ("HIRAGANA", "Japanese"), ("KATAKANA", "Japanese"), ("CJK", "Chinese/Japanese (CJK)"),
            ("THAI", "Thai"), ("HEBREW", "Hebrew"), ("DEVANAGARI", "Devanagari")]
    for ch in str(s):
        if ch.isalpha():
            try:
                n = unicodedata.name(ch)
            except ValueError:
                continue
            for k, lab in keys:
                if n.startswith(k):
                    counts[lab] += 1
                    break
    return counts.most_common(1)[0][0] if counts else "Other"


PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_\-]+)+$")


def parse_site_list(path):
    """FlutterHunt page text -> {package: {app_name, category, downloads}}"""
    meta = {}
    if not Path(path).exists():
        return meta
    toks = [l.strip() for l in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
    for i, t in enumerate(toks):
        if i < 3 or not PKG_RE.match(t):
            continue
        nxt = toks[i + 1] if i + 1 < len(toks) else "Flutter"
        if nxt not in ("Flutter", "Load more") and not nxt.startswith("Built for"):
            continue
        name, cat, dl = toks[i - 1], toks[i - 2], toks[i - 3]
        if cat == name:
            cat = "Unknown"
        try:
            dl = int(dl.replace(",", ""))
        except ValueError:
            dl = None
        meta[t] = {"app_name": name, "category": cat, "downloads": dl}
    return meta


def load_sha2pkg():
    m = {}
    for p in SHA_PKG_CSVS:
        for r in read_csv(p):
            pkg = r.get("pkg_name") or r.get("package_name") or r.get("package")
            if r.get("sha256") and pkg:
                m[r["sha256"].strip().upper()] = pkg.strip()
    return m


try:
    from androguard.core.apk import APK as _APK
except Exception:
    try:
        from androguard.core.bytecodes.apk import APK as _APK
    except Exception:
        _APK = None


try:
    from loguru import logger as _lg
    _lg.remove()
    _lg.add(sys.stderr, level="ERROR")
except Exception:
    pass


def manifest_permissions(data):
    perms = set()
    pat8 = re.compile(rb"android\.permission\.[A-Z_]+")
    perms |= {m.decode() for m in pat8.findall(data)}
    pat16 = re.compile(r"android\.permission\.[A-Z_]+")
    for off in (0, 1):
        perms |= set(pat16.findall(data[off:].decode("utf-16le", errors="ignore")))
    return perms


def inspect_apk(path, group, sha2pkg):
    r = {"apk": path.stem, "group": group, "path": str(path), "apk_mb": round(path.stat().st_size / 1e6, 2),
         "package": sha2pkg.get(path.stem.upper(), ""), "valid_zip": False, "is_flutter": False,
         "has_flutter_assets": False, "abis": "", "dex_count": 0, "dex_mb": 0.0, "libflutter_mb": 0.0,
         "libapp_mb": 0.0, "perms": "", "sens_cats": "", "has_internet": False, "dex_markers": "",
         "dart_pkgs_n": 0, "dart_pkgs": "", "dart_priv_cats": "", "error": "",
         "flutter_evidence": "", "native_flutter_lib_in_apk": False}
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        r["error"] = f"bad zip: {e}"
        return r
    try:
        with z:
            infos = {i.filename: i for i in z.infolist()}
            names = list(infos)
            lf = [n for n in names if n.endswith("libflutter.so")]
            la = [n for n in names if n.endswith("libapp.so")]
            r["valid_zip"] = True
            r["is_flutter"] = bool(lf)
            r["has_flutter_assets"] = any("flutter_assets" in n for n in names)
            r["abis"] = ";".join(sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2}))
            dex = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
            r["dex_count"] = len(dex)
            r["dex_mb"] = round(sum(infos[n].file_size for n in dex) / 1e6, 2)
            pick = lambda lst: next((n for n in lst if "arm64" in n), lst[0] if lst else None)
            fl, app = pick(lf), pick(la)
            r["libflutter_mb"] = round(infos[fl].file_size / 1e6, 2) if fl else 0.0
            r["libapp_mb"] = round(infos[app].file_size / 1e6, 2) if app else 0.0
            try:
                perms = manifest_permissions(z.read("AndroidManifest.xml"))
            except Exception:
                perms = set()
            short = {p.replace("android.permission.", "") for p in perms}
            r["perms"] = ";".join(sorted(short))
            r["has_internet"] = "INTERNET" in short
            r["sens_cats"] = ";".join(c for c, ps in PERM_GROUPS.items() if short & set(ps))
            found = set()
            for n in dex:
                data = z.read(n)
                for k, pat in DEX_MARKERS.items():
                    if k not in found and pat in data:
                        found.add(k)
            r["dex_markers"] = ";".join(sorted(found))
            ev = []
            if lf:
                ev.append("libflutter.so")
            if r["has_flutter_assets"]:
                ev.append("flutter_assets")
            if found & {"flutter_embedding", "flutter_v1", "flutter_methodchannel"}:
                ev.append("dex_flutter_classes")
            r["flutter_evidence"] = ";".join(ev)
            r["is_flutter"] = bool(ev)
            r["native_flutter_lib_in_apk"] = bool(lf)
            if app:
                data = z.read(app)
                pk = {m.decode() for m in re.findall(rb"package:([A-Za-z0-9_]+)/", data)}
                pk -= {"flutter", "dart"}
                r["dart_pkgs_n"] = len(pk)
                r["dart_pkgs"] = ";".join(sorted(pk))
                r["dart_priv_cats"] = ";".join(sorted({PKG2CAT[p] for p in pk if p in PKG2CAT}))
    except Exception as e:
        r["error"] = f"scan error: {e}"
    if not r["package"] and _APK is not None:
        try:
            r["package"] = _APK(str(path)).get_package() or ""
        except Exception:
            pass
    return r


INV_FIELDS = ["apk", "group", "package", "path", "valid_zip", "is_flutter", "has_flutter_assets", "apk_mb", "abis",
              "dex_count", "dex_mb", "libflutter_mb", "libapp_mb", "perms", "sens_cats", "has_internet",
              "dex_markers", "dart_pkgs_n", "dart_pkgs", "dart_priv_cats", "error",
              "flutter_evidence", "native_flutter_lib_in_apk"]


# ---------------------------------------------------------- stage 1
def stage_inventory(limit=None, rescan=False):
    mkdirs()
    sha2pkg = load_sha2pkg()
    old = {} if rescan else {(r["group"], r["apk"]): r for r in read_csv(INV_CSV)}
    todo, dups = [], Counter()
    for group, folder in (("flutter", APK_DIR), ("native", BASELINE_DIR)):
        if not folder.exists():
            if group == "flutter":
                raise SystemExit(f"APK folder not found: {folder}")
            continue
        files = sorted(folder.glob("*.apk"))
        for f in files:
            if is_dup_name(f.stem):
                dups[group] += 1
            elif (group, f.stem) not in old:
                todo.append((f, group))
    print(f"inventory: {len(todo)} new APKs to scan ({sum(dups.values())} '(1)' duplicates ignored, {len(old)} already scanned)")
    done = 0
    lock = threading.Lock()

    def work(item):
        nonlocal done
        res = inspect_apk(item[0], item[1], sha2pkg)
        with lock:
            done += 1
            if done % 25 == 0 or done == len(todo):
                print(f"  scanned {done}/{len(todo)}")
        return res

    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(work, todo):
            old[(r["group"], r["apk"])] = r
    rows = list(old.values())
    write_csv(INV_CSV, rows, INV_FIELDS)
    (D_DATA / "inventory_notes.json").write_text(json.dumps({"duplicates_ignored": dict(dups)}), encoding="utf-8")
    fl = [r for r in rows if str(r["is_flutter"]) == "True" and r["group"] == "flutter"]
    nf = [r for r in rows if str(r["is_flutter"]) != "True" and str(r["valid_zip"]) == "True" and r["group"] == "flutter"]
    print(f"inventory done: {len(fl)} verified Flutter, {len(nf)} files in the Flutter folder are valid APKs but NOT Flutter (excluded), "
          f"{sum(1 for r in rows if str(r['valid_zip']) != 'True')} invalid zips")
    return rows


# ---------------------------------------------------------- stage 2
RUN_FIELDS = ["apk", "group", "status", "termination_state", "components", "callgraph_edges", "sources", "sinks",
              "leaks", "runtime_sec", "callgraph_sec", "taint_sec", "reused", "platform_note", "error_line",
              "ss_sources_loaded", "ss_sinks_loaded", "dex_merged", "arsc_violation_ignored", "multi_dex_warning",
              "dataflow_timeout_hit", "callback_timeout_hit"]
plat_lock, rows_lock = threading.Lock(), threading.Lock()
substituted = {}


def fix_platform(level):
    root = Path(PLATFORMS)
    with plat_lock:
        target = root / f"android-{level}"
        if (target / "android.jar").exists():
            return True
        avail = [int(p.name.split("-", 1)[1]) for p in root.glob("android-*")
                 if p.name.split("-", 1)[1].isdigit() and (p / "android.jar").exists()]
        if not avail:
            return False
        best = min(avail, key=lambda x: (abs(x - level), x))
        shutil.copytree(root / f"android-{best}", target, dirs_exist_ok=True)
        substituted[level] = best
        print(f"[platform] android-{level} missing, copied android-{best}")
        return True


def parse_log(text):
    g = lambda pat, flags=0: (re.search(pat, text, flags) or [None, ""])[1] if re.search(pat, text, flags) else ""
    src = re.search(r"found (\d+) sources and (\d+) sinks", text, re.I)
    sources, sinks = (src.group(1), src.group(2)) if src else ("", "")
    if not src and "No sources found" in text:      # FlowDroid aborts the taint step when it finds no source
        sources = "0"
    ssm = re.search(r"SourceSinkManager with (\d+) sources, (\d+) sinks", text)
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    # the real error, not the harmless startup WARN that contains the word "error"
    err = ([l for l in lines if l.startswith("The data flow analysis has failed")]
           or [l for l in lines if re.match(r"^(?:Exception in thread|[\w.$]+(?:Exception|Error)\b)", l)]
           or [l for l in lines if " ERROR " in l and "No sources found" not in l and "File format violation" not in l])
    return {
        "components": g(r"for (\d+) components"),
        "callgraph_edges": g(r"Callgraph has (\d+) edges", re.I),
        "sources": sources, "sinks": sinks,
        "leaks": g(r"Found (\d+) leaks"),
        "callgraph_sec": g(r"Callgraph construction took (\d+)\s*seconds?", re.I),
        "taint_sec": g(r"(?:Taint analysis|Data flow (?:analysis|solver)) took (\d+)\s*seconds?", re.I),
        "error_line": (err[-1] if err else (lines[-1] if lines else "(empty log)"))[:200],
        "ss_sources_loaded": ssm.group(1) if ssm else "", "ss_sinks_loaded": ssm.group(2) if ssm else "",
        "arsc_violation_ignored": "File format violation" in text and re.search(r"Found \d+ leaks", text) is not None,
        "multi_dex_warning": "Multiple dex files detected" in text,
        "dataflow_timeout_hit": "Timeout reached, stopping the solvers" in text,
        "callback_timeout_hit": "Callback calculation aborted due to timeout" in text,
    }


def classify(text, timed_out, runner_err):
    if re.search(r"Found \d+ leaks", text):   # result printed, even if the process was killed afterwards
        return "completed"
    if timed_out:
        return "timeout"
    if runner_err:
        return "runner_error"
    if "OutOfMemoryError" in text:
        return "out_of_memory"
    if re.search(r"android-\d+[\\/]android\.jar does not exist", text):
        return "missing_platform_jar"
    if "RuntimeException: File format violation" in text:   # only when strict mode aborted the run
        return "arsc_parse_error"
    if re.search(r"exception|error", text, re.I):
        return "crash"
    return "no_result"


def termination_state(xml_path):
    try:
        return ET.parse(xml_path).getroot().get("TerminationState", "")
    except Exception:
        return ""


def stage_run(limit=None, workers=None, retry_failed=False):
    mkdirs()
    if not INV_CSV.exists() and Path(INV_SEED).exists():
        shutil.copy2(INV_SEED, INV_CSV)
        notes = Path(INV_SEED).parent / "inventory_notes.json"
        if notes.exists():
            shutil.copy2(notes, D_DATA / "inventory_notes.json")
        print(f"inventory copied from {INV_SEED} (no rescan needed)")
    inv = read_csv(INV_CSV) or stage_inventory()
    targets = [r for r in inv if (r["group"] == "flutter" and str(r["is_flutter"]) == "True")
               or (r["group"] == "native" and str(r["is_flutter"]) != "True" and str(r["valid_zip"]) == "True")]
    if limit:
        fl = [r for r in targets if r["group"] == "flutter"][:limit]
        targets = fl + [r for r in targets if r["group"] == "native"][:limit]
    prev = {r["apk"]: r for r in read_csv(RUNS_CSV)}
    rows = dict(prev)
    for p in (FLOWDROID_JAR, SOURCES_SINKS, PLATFORMS):
        if not Path(p).exists():
            raise SystemExit(f"Missing FlowDroid file/folder: {p}\nFix the paths at the top of flowdroid_eval.py")
    print(f"run: {len(targets)} APKs ({sum(1 for r in targets if r['group'] == 'flutter')} Flutter, "
          f"{sum(1 for r in targets if r['group'] == 'native')} native baseline), {workers or WORKERS} workers")

    tried = {n for n, r in prev.items() if r.get("status") and r.get("status") != "completed"}
    if tried and not retry_failed:
        print(f"skipping {len(tried)} apps that already failed or timed out (use --retry-failed to rerun them)")

    def run_one(rec):
        name, apk = rec["apk"], Path(rec["path"])
        if name in tried and not retry_failed:
            return prev[name]
        log, xml = D_LOGS / f"{name}.log", D_XML / f"{name}.xml"
        reused = False
        done_re = re.compile(r"Found \d+ leaks")
        if not log.exists() and OLD_RESULTS_DIR and Path(OLD_RESULTS_DIR).exists():
            ol = OLD_RESULTS_DIR / f"{name}.log"
            if ol.exists() and done_re.search(ol.read_text(errors="ignore")):
                shutil.copy2(ol, log)
                if (OLD_RESULTS_DIR / f"{name}.xml").exists():
                    shutil.copy2(OLD_RESULTS_DIR / f"{name}.xml", xml)
                reused = True
        already = log.exists() and done_re.search(log.read_text(errors="ignore")) is not None
        note, runtime, timed_out, runner_err = "", "", False, ""
        if already:
            runtime = prev.get(name, {}).get("runtime_sec", "")
            reused = reused or str(prev.get(name, {}).get("reused", "")) == "True"
            note = prev.get(name, {}).get("platform_note", "")
        else:
            for attempt in range(2):
                cmd = flowdroid_cmd(apk, xml)
                t0 = time.time()
                try:
                    timed_out, late = run_flowdroid(cmd, log)
                    if late:
                        note = (note + "; " if note else "") + "process killed after FlowDroid printed its result"
                    if timed_out:
                        runtime = round(time.time() - t0, 1)
                        break
                except Exception as e:
                    runner_err = str(e)
                    with open(log, "a", encoding="utf-8") as lf:
                        lf.write(f"\nRUNNER ERROR: {e}\n")
                    break
                runtime = round(time.time() - t0, 1)
                text = log.read_text(errors="ignore")
                m = re.search(r"android-(\d+)[\\/]android\.jar does not exist", text)
                if m and attempt == 0 and fix_platform(int(m.group(1))):
                    lvl = int(m.group(1))
                    note = f"android-{lvl} jar missing, used android-{substituted.get(lvl, '?')}"
                    continue
                break
        text = log.read_text(errors="ignore") if log.exists() else ""
        info = parse_log(text)
        status = classify(text, timed_out, runner_err)
        row = {"apk": name, "group": rec["group"], "status": status,
               "termination_state": termination_state(xml) if xml.exists() else "",
               "runtime_sec": runtime, "reused": reused, "platform_note": note,
               "dex_merged": "-d" in FLOWDROID_EXTRA_ARGS, **info}
        if status == "completed":
            row["error_line"] = ""
        print(f"  {name[:16]}  {rec['group']:7s} {status:15s} leaks={row['leaks']} sources={row['sources']} t={runtime}")
        with rows_lock:
            rows[name] = row
            write_csv(RUNS_CSV, list(rows.values()), RUN_FIELDS)
        return row

    with ThreadPoolExecutor(max_workers=workers or WORKERS) as ex:
        list(ex.map(run_one, targets))
    write_csv(RUNS_CSV, list(rows.values()), RUN_FIELDS)
    if substituted:
        print("Platform jars substituted:", substituted)
    print("run done ->", RUNS_CSV)


# ---------------------------------------------------------- stage 3
def leak_details(keep=None):
    out = []
    for xml in sorted(D_XML.glob("*.xml")):
        if keep is not None and xml.stem not in keep:   # ignore XML left over from other datasets
            continue
        try:
            root = ET.parse(xml).getroot()
        except Exception:
            continue
        for res in root.iter("Result"):
            sink, srcs = res.find("Sink"), res.find("Sources")
            if sink is None:
                continue

            def api(el):
                s = (el.get("Statement") or "") + " " + (el.get("MethodSourceSinkDefinition") or "")
                m = re.search(r"<([A-Za-z0-9_.$]+): [^ ]+ ([A-Za-z0-9_<>$]+)\(", s)
                return (m.group(1), m.group(2)) if m else ("unknown", "unknown")

            sc, sm = api(sink)
            for s in (srcs.findall("Source") if srcs is not None else []):
                c, m = api(s)
                out.append({"apk": xml.stem, "source_class": c, "source_method": m,
                            "source_category": categorize(c, SOURCE_CATS, "other"),
                            "sink_class": sc, "sink_method": sm, "sink_category": categorize(sc, SINK_CATS, "other")})
    return out


def stage_analyze():
    import pandas as pd
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    mkdirs()
    inv = pd.DataFrame(read_csv(INV_CSV))
    if inv.empty:
        raise SystemExit("No inventory yet. Run:  py flowdroid_eval.py inventory")
    runs = pd.DataFrame(read_csv(RUNS_CSV))
    if "native_flutter_lib_in_apk" not in inv.columns:
        inv["native_flutter_lib_in_apk"] = inv["is_flutter"]
        inv["flutter_evidence"] = ""
    for c in ("is_flutter", "valid_zip", "has_internet", "native_flutter_lib_in_apk"):
        inv[c] = inv[c].astype(str).str.lower().eq("true")
    for c in ("apk_mb", "dex_mb", "libapp_mb", "libflutter_mb", "dex_count", "dart_pkgs_n"):
        inv[c] = pd.to_numeric(inv[c], errors="coerce")
    for c in ("perms", "sens_cats", "dex_markers", "dart_pkgs", "dart_priv_cats", "package"):
        inv[c] = inv[c].fillna("").astype(str)
    if runs.empty:
        runs = pd.DataFrame(columns=RUN_FIELDS)
    for c in ("components", "callgraph_edges", "sources", "sinks", "leaks", "runtime_sec", "callgraph_sec", "taint_sec"):
        runs[c] = pd.to_numeric(runs[c], errors="coerce")
    df = inv.merge(runs.drop(columns=["group"], errors="ignore"), on="apk", how="left")

    meta = parse_site_list(SITE_LIST_TXT)
    df["category"] = df["package"].map(lambda p: meta.get(p, {}).get("category", "Unknown"))
    df["downloads"] = df["package"].map(lambda p: meta.get(p, {}).get("downloads"))
    df["app_name"] = df["package"].map(lambda p: meta.get(p, {}).get("app_name", ""))
    df["name_script"] = df["app_name"].map(lambda s: name_script(s) if s else "Unknown")

    n_markers = lambda s: len([m for m in s.split(";") if m.startswith("api_")])
    df["native_sens_api_n"] = df["dex_markers"].map(n_markers)
    df["sens_cats_n"] = df["sens_cats"].map(lambda s: len([x for x in s.split(";") if x]))
    df["dart_priv_n"] = df["dart_priv_cats"].map(lambda s: len([x for x in s.split(";") if x]))
    df["dex_share"] = (df["dex_mb"] / (df["dex_mb"] + df["libapp_mb"])).where(df["libapp_mb"] > 0)
    df["completed"] = df["status"].eq("completed")
    df["surface"] = (df["is_flutter"] & df["has_internet"] & (df["sens_cats_n"] >= 1)
                     & ((df["dart_priv_n"] >= 1) | (df["native_sens_api_n"] >= 1)))
    df["blind_spot_suspect"] = df["surface"] & df["completed"] & df["leaks"].eq(0)
    df.to_csv(D_RES / "master_per_app.csv", index=False, encoding="utf-8")

    F = df[(df["group"] == "flutter") & df["is_flutter"]]
    N = df[(df["group"] == "native") & ~df["is_flutter"]]
    FC, NC = F[F["completed"]], N[N["completed"]]
    det = pd.DataFrame(leak_details(set(inv["apk"])),
                       columns=["apk", "source_class", "source_method", "source_category",
                                "sink_class", "sink_method", "sink_category"])
    det.to_csv(D_RES / "leak_details.csv", index=False, encoding="utf-8")
    fails = df[df["status"].notna() & ~df["completed"]][["apk", "group", "package", "status", "termination_state",
                                                          "apk_mb", "dex_mb", "runtime_sec", "error_line"]]
    fails.to_csv(D_RES / "failures.csv", index=False, encoding="utf-8")
    df[df["blind_spot_suspect"]].sort_values("native_sens_api_n", ascending=False)[
        ["apk", "package", "app_name", "category", "sens_cats", "dart_priv_cats", "dex_markers", "sources", "leaks"]
    ].to_csv(D_RES / "blind_spot_candidates.csv", index=False, encoding="utf-8")
    pool = FC[FC["surface"]]
    k = min(MANUAL_SAMPLE_SIZE, len(pool))
    if k:
        smp = pool.sample(n=k, random_state=SEED)[["apk", "package", "app_name", "sens_cats", "dart_priv_cats", "leaks"]].copy()
        smp.columns = ["apk", "package", "app_name", "declared_sensitive_permissions", "dart_privacy_packages", "flowdroid_leaks"]
        for c in ("ground_truth_leak_YES_NO", "evidence_how_verified", "validated_by"):
            smp[c] = ""
        smp.to_csv(D_RES / "manual_validation_sample.csv", index=False, encoding="utf-8")

    # ------------------------------------------------ figures
    FIGS = []

    def save(fig, name, title, caption, why):
        fig.tight_layout()
        fig.savefig(D_FIG / name, dpi=200)
        plt.close(fig)
        FIGS.append((name, title, caption, why))

    def bar(ax, labels, vals, color="#1F4E79", horizontal=True):
        (ax.barh if horizontal else ax.bar)(labels, vals, color=color)
        if horizontal:
            ax.invert_yaxis()
            for i, v in enumerate(vals):
                ax.text(v, i, f" {v}", va="center", fontsize=8)

    n_files = len(df[df["group"] == "flutter"])
    funnel = [("Packages in candidate list", CANDIDATES_LISTED), ("Matched in AndroZoo", MATCHED_IN_ANDROZOO),
              ("APK files obtained", n_files), ("Verified Flutter", len(F)),
              ("FlowDroid completed", len(FC))]
    funnel = [(a, b) for a, b in funnel if b is not None]
    fig, ax = plt.subplots(figsize=(7, 3.4))
    bar(ax, [a for a, _ in funnel], [b for _, b in funnel])
    ax.set_title("Dataset selection funnel")
    ax.set_xlabel("number of apps")
    save(fig, "fig01_selection_funnel.png", "Dataset selection funnel",
         "How the candidate list was reduced to the analysed apps.",
         "Shows on what basis apps were kept or dropped (availability, Flutter verification, analysis success).")

    if len(F) and (F["category"] != "Unknown").any():
        vc = F["category"].value_counts().head(15)
        fig, ax = plt.subplots(figsize=(7, 4.5))
        bar(ax, vc.index.tolist(), vc.values.tolist())
        ax.set_title("Play Store category of analysed Flutter apps (top 15)")
        ax.set_xlabel("apps")
        save(fig, "fig02_categories.png", "Category distribution",
             "Category labels come from the FlutterHunt list.", "Why the sample is diverse and not one domain.")

    if len(F) and F["downloads"].notna().any():
        bins = [0, 1e5, 1e6, 1e7, 1e8, 1e12]
        labs = ["<100k", "100k-1M", "1M-10M", "10M-100M", "100M+"]
        pop = pd.cut(F["downloads"].astype(float), bins=bins, labels=labs, right=False).value_counts().reindex(labs).fillna(0).astype(int)
        fig, ax = plt.subplots(figsize=(6, 3.4))
        bar(ax, labs, pop.values.tolist(), horizontal=False)
        ax.set_title("Popularity (Play Store installs) of analysed apps")
        ax.set_ylabel("apps")
        save(fig, "fig03_popularity.png", "Popularity tiers",
             "Install bucket reported by the FlutterHunt list.", "Why results are not only about tiny hobby apps.")

    if len(F) and (F["name_script"] != "Unknown").any():
        vc = F["name_script"].value_counts()
        fig, ax = plt.subplots(figsize=(6.5, 3.6))
        bar(ax, vc.index.tolist(), vc.values.tolist())
        ax.set_title("Script of the app name (proxy for market/language)")
        ax.set_xlabel("apps")
        save(fig, "fig04_market_proxy.png", "Market/language proxy",
             "Writing system of the app's store name. A rough proxy only, not the publisher's country.",
             "Responds to the panel's 'all Chinese-market apps' criticism.")

    if len(F):
        fig, ax = plt.subplots(figsize=(6.5, 3.6))
        ax.hist(F["apk_mb"].dropna(), bins=30, color="#1F4E79")
        ax.set_title("APK size of analysed Flutter apps")
        ax.set_xlabel("MB")
        ax.set_ylabel("apps")
        save(fig, "fig05_apk_size.png", "APK size distribution", "Distribution of APK sizes.",
             "Large APKs drive FlowDroid memory use and timeouts.")

        d = F["dex_share"].dropna()
        if len(d):
            fig, ax = plt.subplots(figsize=(6.5, 3.6))
            ax.hist(d * 100, bins=25, color="#C55A11")
            ax.axvline(d.median() * 100, color="k", ls="--", label=f"median {d.median() * 100:.0f}%")
            ax.set_title("Share of app code FlowDroid can read (DEX) vs Dart AOT (libapp.so)")
            ax.set_xlabel("DEX size / (DEX + libapp.so) in %")
            ax.set_ylabel("apps")
            ax.legend()
            save(fig, "fig06_code_visibility.png", "Code visible to FlowDroid",
                 "DEX bytes vs libapp.so bytes per app (size is a proxy for amount of code).",
                 "Why FlowDroid sees only part of a Flutter app: the Dart logic is compiled to libapp.so, which Soot does not read.")

    if len(runs):
        vc = runs["status"].value_counts()
        fig, ax = plt.subplots(figsize=(6.5, 3.4))
        bar(ax, vc.index.tolist(), vc.values.tolist())
        ax.set_title("FlowDroid run outcome")
        ax.set_xlabel("apps")
        save(fig, "fig07_run_status.png", "Run outcomes", "Completed vs timeout/crash/out-of-memory.",
             "Why some apps have no result and what the tool's own failure modes are.")

    if len(FC):
        fig, axs = plt.subplots(1, 2, figsize=(9, 3.6))
        axs[0].hist(FC["sources"].dropna(), bins=range(0, int(FC["sources"].max() or 0) + 3), color="#1F4E79")
        axs[0].set_title("Sources FlowDroid found / app")
        axs[0].set_xlabel("sources")
        axs[0].set_ylabel("apps")
        axs[1].hist(FC["leaks"].dropna(), bins=range(0, int(FC["leaks"].max() or 0) + 3), color="#C55A11")
        axs[1].set_title("Leaks FlowDroid reported / app")
        axs[1].set_xlabel("leaks")
        save(fig, "fig08_sources_leaks.png", "Sources and leaks per Flutter app",
             "Histogram over completed Flutter apps.", "Core result for RQ3: how often FlowDroid finds anything in Flutter apps.")

        fig, ax = plt.subplots(figsize=(6.5, 4))
        ax.scatter(FC["components"], FC["callgraph_edges"], s=14, c="#1F4E79", label="Flutter")
        if len(NC):
            ax.scatter(NC["components"], NC["callgraph_edges"], s=14, c="#C55A11", label="native baseline")
        ax.set_yscale("log")
        ax.set_xlabel("Android components")
        ax.set_ylabel("call-graph edges (log)")
        ax.set_title("Call-graph size vs number of components")
        ax.legend()
        save(fig, "fig09_callgraph_vs_components.png", "Call-graph size vs components",
             "If call-graph size stays flat while components grow, the analysis is not seeing the app's logic.",
             "Why the call graph is small: evidence that the Dart layer is outside the analysed graph.")

    if len(FC):
        rows_ = []
        for cat in PERM_GROUPS:
            has = FC[FC["sens_cats"].str.contains(cat, regex=False)]
            rows_.append((cat, len(has), int(((has["sources"] > 0) | (has["leaks"] > 0)).sum())))
        rows_ = [r for r in rows_ if r[1] > 0]
        if rows_:
            fig, ax = plt.subplots(figsize=(7.5, 4))
            lab = [r[0] for r in rows_]
            ax.bar(lab, [r[1] for r in rows_], color="#BFBFBF", label="apps declaring the permission group")
            ax.bar(lab, [r[2] for r in rows_], color="#1F4E79", label="...where FlowDroid found a source or leak")
            ax.set_ylabel("apps")
            ax.set_title("Declared sensitive permissions vs what FlowDroid detected")
            plt.setp(ax.get_xticklabels(), rotation=35, ha="right")
            ax.legend()
            save(fig, "fig10_permissions_vs_detection.png", "Permissions vs detection",
                 "Grey = apps whose manifest declares the group; blue = of those, apps with any FlowDroid source/leak.",
                 "A visible gap between grey and blue shows privacy surface that the tool did not see.")

        allp = Counter(p for s in F["dart_pkgs"] for p in s.split(";") if p in PKG2CAT)
        if allp:
            top = allp.most_common(15)
            fig, ax = plt.subplots(figsize=(7, 4.5))
            bar(ax, [f"{p} ({PKG2CAT[p]})" for p, _ in top], [c for _, c in top])
            ax.set_title("Privacy-relevant Dart packages found in libapp.so")
            ax.set_xlabel("apps")
            save(fig, "fig11_dart_privacy_packages.png", "Dart privacy packages",
                 "pub.dev packages recovered from 'package:' strings in the Dart AOT snapshot.",
                 "Shows privacy-relevant logic that lives in Dart, outside FlowDroid's view.")

        t = FC[FC["runtime_sec"].notna()]
        if len(t):
            fig, ax = plt.subplots(figsize=(6.5, 4))
            ax.scatter(t["dex_mb"], t["runtime_sec"] / 60, s=14, c="#1F4E79")
            ax.set_xlabel("DEX size (MB)")
            ax.set_ylabel("runtime (min)")
            ax.set_title("FlowDroid runtime vs DEX size")
            save(fig, "fig12_runtime.png", "Runtime vs DEX size", "Per-app analysis time.",
                 "Why large apps time out; supports the analysis-overhead metric (M5).")

    if len(FC) and len(NC):
        fk, nk = int((FC["leaks"] > 0).sum()), int((NC["leaks"] > 0).sum())
        fig, ax = plt.subplots(figsize=(5.5, 3.6))
        vals = [100 * fk / len(FC), 100 * nk / len(NC)]
        errs = []
        for k_, n_ in ((fk, len(FC)), (nk, len(NC))):
            lo, hi = wilson(k_, n_)
            errs.append((100 * k_ / n_ - 100 * lo, 100 * hi - 100 * k_ / n_))
        ax.bar(["Flutter", "native baseline"], vals, yerr=list(zip(*errs)), capsize=5, color=["#1F4E79", "#C55A11"])
        ax.set_ylabel("% of apps with >= 1 reported leak")
        ax.set_title("FlowDroid detection rate: Flutter vs native (95% CI)")
        save(fig, "fig13_flutter_vs_native.png", "Flutter vs native detection rate",
             "Share of apps with at least one leak, with Wilson 95% confidence intervals.",
             "The control group: shows FlowDroid does find leaks in ordinary apps, so zeros in Flutter are not just a broken setup.")

    if len(det):
        grp = df.set_index("apk")["group"].to_dict()
        det["group"] = det["apk"].map(grp)
        vc = det.groupby(["source_category", "group"]).size().unstack(fill_value=0)
        fig, ax = plt.subplots(figsize=(7, 4))
        vc.plot(kind="barh", ax=ax, color=["#1F4E79", "#C55A11"][: vc.shape[1]])
        ax.set_title("Types of leaks FlowDroid reported (by source category)")
        ax.set_xlabel("reported leak paths")
        save(fig, "fig14_leak_types.png", "Leak types", "Source categories of every leak path in the XML results.",
             "Shows what kind of private data FlowDroid can see, and whether it differs between Flutter and native apps.")

    pd.DataFrame(FIGS, columns=["file", "title", "caption", "why_this_figure"]).to_csv(
        D_FIG / "figure_captions.csv", index=False, encoding="utf-8")

    # ------------------------------------------------ statistics
    def med(s):
        s = pd.to_numeric(s, errors="coerce").dropna()
        return float(s.median()) if len(s) else float("nan")

    def spearman(a, b):
        try:
            x = pd.DataFrame({"a": pd.to_numeric(a, errors="coerce"), "b": pd.to_numeric(b, errors="coerce")}).dropna()
            # Spearman = Pearson on ranks (no scipy needed)
            return float(x["a"].rank().corr(x["b"].rank())) if len(x) > 4 else float("nan")
        except Exception:
            return float("nan")

    S = {}
    S["n_flutter"], S["n_fc"], S["n_native"], S["n_nc"] = len(F), len(FC), len(N), len(NC)
    S["fc_zero_sources"] = int((FC["sources"] == 0).sum())
    S["fc_zero_leaks"] = int((FC["leaks"] == 0).sum())
    S["fc_any_leak"] = int((FC["leaks"] > 0).sum())
    S["nc_any_leak"] = int((NC["leaks"] > 0).sum()) if len(NC) else 0
    S["edges_top"] = FC["callgraph_edges"].value_counts().head(3).to_dict() if len(FC) else {}
    S["surface_n"] = int(FC["surface"].sum()) if len(FC) else 0
    S["blind_n"] = int(FC["blind_spot_suspect"].sum()) if len(FC) else 0
    S["native_api_zero_src"] = int(((FC["native_sens_api_n"] >= 1) & (FC["sources"] == 0)).sum()) if len(FC) else 0
    S["native_api_any"] = int((FC["native_sens_api_n"] >= 1).sum()) if len(FC) else 0
    S["rho_flutter"] = spearman(FC["sens_cats_n"], FC["sources"]) if len(FC) else float("nan")
    S["rho_native"] = spearman(NC["sens_cats_n"], NC["sources"]) if len(NC) else float("nan")
    st = df[df["status"].notna()]
    S["status_counts"] = st["status"].value_counts().to_dict()
    S["reused_n"] = int(st["reused"].astype(str).eq("True").sum())
    S["plat_sub"] = int((st["platform_note"].fillna("") != "").sum())
    as_bool = lambda col: st[col].astype(str).eq("True") if col in st.columns else pd.Series(False, index=st.index)
    S["arsc_ignored"] = int((as_bool("arsc_violation_ignored") & st["status"].eq("completed")).sum())
    S["multidex_warn"] = int(as_bool("multi_dex_warning").sum())
    done_ = st["status"].eq("completed")
    S["dt_hit"] = int((as_bool("dataflow_timeout_hit") & done_).sum())
    S["ct_hit"] = int((as_bool("callback_timeout_hit") & done_).sum())
    ssl = pd.to_numeric(st.get("ss_sources_loaded", pd.Series(dtype=float)), errors="coerce").dropna()
    skl = pd.to_numeric(st.get("ss_sinks_loaded", pd.Series(dtype=float)), errors="coerce").dropna()
    S["ss_loaded"] = (f"{int(ssl.mode()[0])} sources / {int(skl.mode()[0])} sinks (as FlowDroid reported loading them)"
                      if len(ssl) and len(skl) else "n/a")
    summary = [("flutter_apps_verified", S["n_flutter"]), ("flutter_completed", S["n_fc"]),
               ("native_baseline_completed", S["n_nc"]),
               ("median_components", med(FC["components"])), ("median_callgraph_edges", med(FC["callgraph_edges"])),
               ("median_sources", med(FC["sources"])), ("median_sinks", med(FC["sinks"])),
               ("median_leaks", med(FC["leaks"])), ("median_runtime_sec", med(FC["runtime_sec"])),
               ("median_apk_mb", med(F["apk_mb"])), ("median_dex_share", med(F["dex_share"])),
               ("flutter_zero_sources", S["fc_zero_sources"]), ("flutter_zero_leaks", S["fc_zero_leaks"]),
               ("flutter_any_leak", S["fc_any_leak"]), ("privacy_surface_apps", S["surface_n"]),
               ("blind_spot_suspects", S["blind_n"])]
    pd.DataFrame(summary, columns=["metric", "value"]).to_csv(D_RES / "summary_stats.csv", index=False)

    # ------------------------------------------------ report
    mk = lambda d: ", ".join(f"{int(k)} edges: {v} apps" for k, v in d.items()) or "n/a"
    fmtp = lambda x: "n/a" if x != x else f"{x:.2f}"
    n_dups = json.loads((D_DATA / "inventory_notes.json").read_text()).get("duplicates_ignored", {}) \
        if (D_DATA / "inventory_notes.json").exists() else {}
    n_notflutter = int(((df["group"] == "flutter") & ~df["is_flutter"]).sum())
    ss_hash = hashlib.sha256(Path(SOURCES_SINKS).read_bytes()).hexdigest()[:16] if Path(SOURCES_SINKS).exists() else "n/a"
    try:
        out = subprocess.run(["java", "-version"], capture_output=True, text=True, timeout=20).stderr.splitlines()
        jv = next((l for l in out if "version" in l), out[0] if out else "n/a")
    except Exception:
        jv = "n/a"
    cfg = {"generated": datetime.now().isoformat(timespec="seconds"), "flowdroid_jar": Path(FLOWDROID_JAR).name,
           "heap": HEAP, "timeout_sec": TIMEOUT_SEC, "workers": WORKERS, "sources_sinks_sha256_16": ss_hash,
           "java": jv, "python": platform.python_version(), "seed": SEED,
           "sources_sinks_file": Path(SOURCES_SINKS).name, "sources_sinks_loaded": S["ss_loaded"],
           "extra_flowdroid_args": FLOWDROID_EXTRA_ARGS, "arsc_non_strict": ARSC_NON_STRICT}
    (OUT / "run_config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    prox = "yes" if meta else "no (site_list.txt not provided: categories/popularity unavailable)"
    L = []
    A = L.append
    A("FLOWDROID EVALUATION ON FLUTTER APPLICATIONS - AUTO-GENERATED REPORT")
    A(f"Generated: {cfg['generated']}")
    A("=" * 78)
    A("\n1. EXPERIMENTAL SETUP")
    A(f"  Tool            : FlowDroid ({cfg['flowdroid_jar']}), Java: {jv}")
    A(f"  Configuration   : heap {HEAP}, {TIMEOUT_SEC // 60}-minute limit per app, {WORKERS} parallel runs,")
    A(f"                    Android platform jars with nearest-API substitution when an exact android.jar was missing.")
    A(f"  Sources/sinks   : {Path(SOURCES_SINKS).name} (FlowDroid's default list, sha256 prefix {ss_hash}); loaded: {S['ss_loaded']}")
    A(f"  DEX handling    : {'all classesN.dex merged (-d / --mergedexfiles)' if '-d' in FLOWDROID_EXTRA_ARGS else 'classes.dex only'}; "
      f"runs still showing the single-DEX warning: {S['multidex_warn']}")
    A(f"  Resource parser : {'non-strict (ARSCFileParser.STRICT_MODE=false): format violations logged, not fatal' if ARSC_NON_STRICT else 'strict (FlowDroid default)'}; "
      f"completed runs where a resources.arsc violation was ignored: {S['arsc_ignored']}")
    A(f"  FlowDroid args  : {' '.join(FLOWDROID_EXTRA_ARGS)}  (outer kill limit {TIMEOUT_SEC} s)")
    A(f"  Partial results : completed runs that hit FlowDroid's data-flow timeout: {S['dt_hit']}; callback timeout: {S['ct_hit']}")
    A("                    (their leak counts are lower bounds)")
    A(f"  Runs reused from earlier batch (not repeated): {S['reused_n']}; runs that needed a substitute platform jar: {S['plat_sub']}")
    A("  Reproducibility : run_config.json, 02_flowdroid_raw (every log + XML), 03_results (all tables).")
    A("\n2. DATASET AND SELECTION BASIS")
    A(f"  Source of the candidate list: {DATASET_SOURCE_NOTE}")
    A("  Why these apps? Selection rules, applied in this order:")
    if CANDIDATES_LISTED is not None:
        A(f"   1. Listed as a Flutter app in the candidate list                                -> {CANDIDATES_LISTED} packages")
    if MATCHED_IN_ANDROZOO is not None:
        A(f"   2. Present in the AndroZoo research repository (so the exact APK can be cited)  -> {MATCHED_IN_ANDROZOO} matched")
    A(f"   3. APK obtained and readable                                                    -> {n_files} files "
      f"({sum(n_dups.values()) if n_dups else 0} duplicate downloads ignored)")
    A(f"   4. Independently verified as Flutter (libflutter.so, flutter_assets or Flutter classes in DEX) -> {S['n_flutter']} apps "
      f"({n_notflutter} files were not Flutter or unreadable and were excluded)")
    A(f"   5. FlowDroid finished with a result                                              -> {S['n_fc']} apps")
    nlib = int(F["native_flutter_lib_in_apk"].sum()) if len(F) else 0
    A(f"  Of the verified apps, {nlib} contain libflutter.so in the APK; {len(F) - nlib} are base-only APKs (Flutter detected via")
    A("  flutter_assets / Flutter classes in DEX; their native libs live in split APKs that AndroZoo does not keep).")
    A(f"  DEX-share and Dart-package evidence exist only for apps that contain libapp.so (n={int((F['libapp_mb'] > 0).sum()) if len(F) else 0}).")
    A(f"  Category/popularity metadata available: {prox}")
    if len(F) and (F["category"] != "Unknown").any():
        A("  Top categories : " + ", ".join(f"{k} ({v})" for k, v in F["category"].value_counts().head(6).items()))
    if len(F) and F["downloads"].notna().any():
        A(f"  Median installs: {int(F['downloads'].dropna().median()):,} (listed Play Store bucket)")
    if len(F) and (F["name_script"] != "Unknown").any():
        A("  App-name scripts (market proxy): " + ", ".join(f"{k} ({v})" for k, v in F["name_script"].value_counts().head(6).items()))
    A("  Limits: popularity-ranked list and AndroZoo availability bias the sample towards well-known apps; the APK")
    A("  in AndroZoo may be an older release than the one on the Play Store today (hence the libflutter.so check).")
    A("\n3. METRICS USED")
    A("  Coverage metrics (measured, no ground truth needed):")
    A("   C1 sources/sinks found per app; C2 call-graph edges and components; C3 leaks reported;")
    A("   C4 DEX share = DEX bytes / (DEX + libapp.so bytes), proxy for code visible to a bytecode analyser;")
    A("   C5 runtime and failure mode (completed / timeout / out_of_memory / crash / missing_platform_jar).")
    A("  Proxy metric for missed behaviour (NOT a ground-truth false-negative rate):")
    A("   'Privacy-surface app' = INTERNET + >=1 sensitive permission group declared + (privacy-relevant Dart package in")
    A("   libapp.so OR sensitive Android API referenced in DEX).")
    A("   'Suspected blind spot' = privacy-surface app for which FlowDroid completed and reported 0 leaks.")
    A("  Precision / recall / F1 / FNR need verified ground truth; see section 7.")
    A("\n4. RESULTS")
    A(f"  Flutter apps analysed (completed)        : {S['n_fc']} of {S['n_flutter']} verified")
    A(f"  Apps with 0 sources found                : {P(S['fc_zero_sources'], S['n_fc'])}")
    A(f"  Apps with 0 leaks reported               : {P(S['fc_zero_leaks'], S['n_fc'])}")
    A(f"  Apps with >= 1 leak reported             : {P(S['fc_any_leak'], S['n_fc'])}")
    A(f"  Median components / call-graph edges     : {med(FC['components']):.0f} / {med(FC['callgraph_edges']):.0f}")
    A(f"  Most frequent call-graph sizes           : {mk(S['edges_top'])}")
    A(f"  Median sources / sinks / leaks           : {med(FC['sources']):.0f} / {med(FC['sinks']):.0f} / {med(FC['leaks']):.0f}")
    A(f"  Median runtime                           : {med(FC['runtime_sec']) / 60:.1f} min" if med(FC['runtime_sec']) == med(FC['runtime_sec']) else "  Median runtime                           : n/a (reused runs have no timing)")
    A(f"  Median DEX share of (DEX + libapp.so)    : {100 * med(F['dex_share']):.0f}%" if med(F['dex_share']) == med(F['dex_share']) else "  Median DEX share                         : n/a")
    A(f"  Privacy-surface apps                     : {P(S['surface_n'], S['n_fc'])}")
    A(f"  Suspected blind spots                    : {P(S['blind_n'], S['surface_n'])} of privacy-surface apps")
    if S["n_nc"]:
        A(f"  Native baseline with >= 1 leak           : {P(S['nc_any_leak'], S['n_nc'])}")
    else:
        A("  Native baseline                          : none analysed (put native APKs in BASELINE_DIR for a control group)")
    A(f"  Run outcomes (all groups)                : {S['status_counts']}")
    if len(det):
        grp = df.set_index("apk")["group"].to_dict()
        det["group"] = det["apk"].map(grp)
        for g_, lab in (("flutter", "Flutter"), ("native", "Native baseline")):
            d_ = det[det["group"] == g_]
            if len(d_):
                A(f"  {lab} leak types (source -> sink)      : " + "; ".join(
                    f"{a} -> {b}: {c}" for (a, b), c in d_.groupby(["source_category", "sink_category"]).size().sort_values(ascending=False).head(5).items()))
    A("\n5. WHY-QUESTIONS")
    A("  Q1. Why were these apps chosen?")
    A("      They are real, publicly distributed Flutter apps from a documented list, retrievable from a citable")
    A("      repository, and each one is verified by inspecting the APK (not trusted from the list). See section 2.")
    A("  Q2. Why FlowDroid as the baseline?")
    A("      It is the standard open-source static taint analyser for Android and is the tool most privacy studies build")
    A("      on, so its behaviour on Flutter is the relevant reference point. Using one tool is a limitation (section 6).")
    A("  Q3. Why does FlowDroid report so little on Flutter apps?")
    A(f"      Evidence in this data set: {S['fc_zero_sources']}/{S['n_fc']} completed apps have zero sources; the call-graph")
    A(f"      sizes repeat across apps ({mk(S['edges_top'])}); and the median DEX share is "
      + (f"{100 * med(F['dex_share']):.0f}%" if med(F['dex_share']) == med(F['dex_share']) else "n/a") + ".")
    A("      Two explanations fit and this data cannot separate them:")
    A("       (a) the app logic is compiled ahead-of-time to libapp.so, which FlowDroid's Soot front end does not read;")
    A("       (b) the Java/Kotlin plugin code that calls Android APIs is only reached through MethodChannel callbacks,")
    A("           which FlowDroid does not treat as entry points, so those APIs look unreachable.")
    A(f"      Support for (b): {S['native_api_any']} Flutter apps reference sensitive Android APIs in DEX, and "
      f"{S['native_api_zero_src']} of them still had 0 sources.")
    A(f"      Rank correlation (declared sensitive permission groups vs sources found): Flutter {fmtp(S['rho_flutter'])}, "
      f"native {fmtp(S['rho_native'])}.")
    A("      A clearly higher correlation for native apps would indicate the tool works normally outside Flutter.")
    A("  Q4. Why did some runs fail or time out?")
    A(f"      Outcomes: {S['status_counts']}. failures.csv lists each failed app with its last error line.")
    rt = FC[FC["runtime_sec"].notna()]
    rho_rt = spearman(rt["dex_mb"], rt["runtime_sec"]) if len(rt) else float("nan")
    A(f"      Rank correlation DEX size vs runtime (apps with timing): {fmtp(rho_rt)} (n={len(rt)}); see fig12.")
    A(f"      Runs that needed a substitute android.jar: {S['plat_sub']}.")
    A("  Q5. Why is there no precision/recall/FNR here?")
    A("      Those metrics need a verified list of real leaks per app. None exists for these APKs. Instead this report")
    A("      gives coverage metrics and a proxy (suspected blind spots). A random, reproducible sample of apps to verify")
    A("      by hand or with dynamic analysis is in manual_validation_sample.csv (seed %d)." % SEED)
    A("      Do not report 'FlowDroid has a 100% false-negative rate' unless the verified sample supports it.")
    A("\n6. THREATS TO VALIDITY")
    A("   - Selection bias: popularity-ranked list + AndroZoo availability; names/categories are the list's, not audited.")
    A("   - Version bias: AndroZoo APK may differ from the current Play Store release.")
    A("   - Tool configuration: FlowDroid default sources/sinks, one tool, one timeout; no ICC or Flutter-specific modelling.")
    A("   - Non-strict resource parsing: apps whose resources.arsc broke FlowDroid's strict parser were analysed with")
    A("     violations ignored; their layout-based callbacks may be incomplete (flagged in arsc_violation_ignored).")
    A("   - Proxies: permissions and package strings show potential, not proof, of a leak; obfuscation can hide packages.")
    A("   - Platform-jar substitution may slightly change call-graph construction.")
    A("   - Internal timeouts: runs that hit FlowDroid's callback or data-flow timeout report partial results (lower bounds).")
    A("   - Native baseline is small or absent, which limits the 'FlowDroid works elsewhere' comparison.")
    A("\n7. NEXT STEPS FOR A GROUND-TRUTH EVALUATION")
    A("   1. Open manual_validation_sample.csv and verify each app (Frida hooks on MethodChannel / network, or manual).")
    A("   2. Fill ground_truth_leak_YES_NO, then P/R/F1/FNR can be computed on that sample only.")
    A("   3. Run the proposed Blutter+Frida pipeline on the same sample and compare against FlowDroid.")
    (D_REP / "evaluation_report.txt").write_text("\n".join(L), encoding="utf-8")

    cap = ["FIGURE CAPTIONS (copy into the thesis)\n"]
    for i, (f, t, c, w) in enumerate(FIGS, 1):
        cap.append(f"{f}\n  Caption: {t}. {c}\n  Why included: {w}\n")
    (D_FIG / "figure_captions.txt").write_text("\n".join(cap), encoding="utf-8")

    imgs = "\n".join(f'<h3>{t}</h3><img src="../04_figures/{f}" style="max-width:820px"><p><b>Caption:</b> {c}<br>'
                     f'<b>Why:</b> {w}</p>' for f, t, c, w in FIGS)
    show = FC[["apk", "package", "category", "components", "callgraph_edges", "sources", "sinks", "leaks"]].head(50)
    html = f"""<!doctype html><meta charset="utf-8"><title>FlowDroid on Flutter - results</title>
<style>body{{font-family:Segoe UI,Arial;margin:30px;max-width:900px}}table{{border-collapse:collapse;font-size:12px}}
td,th{{border:1px solid #bbb;padding:3px 7px}}pre{{background:#f4f4f4;padding:12px;white-space:pre-wrap;font-size:12px}}</style>
<h1>FlowDroid on Flutter apps</h1><pre>{chr(10).join(L)}</pre><h2>Figures</h2>{imgs}
<h2>First 50 completed Flutter apps</h2>{show.to_html(index=False)}"""
    (D_REP / "index.html").write_text(html, encoding="utf-8")

    (OUT / "00_README.txt").write_text(
        "FOLDER GUIDE\n"
        "01_dataset/inventory.csv      one row per APK: Flutter check, sizes, permissions, Dart packages, DEX markers\n"
        "02_flowdroid_raw/             every FlowDroid log and XML result (raw evidence)\n"
        "03_results/master_per_app.csv everything joined per app (use this for any extra analysis)\n"
        "03_results/summary_stats.csv  headline numbers\n"
        "03_results/leak_details.csv   each reported leak: source API -> sink API\n"
        "03_results/failures.csv       apps without a result and why\n"
        "03_results/blind_spot_candidates.csv  apps with privacy surface but 0 reported leaks\n"
        "03_results/manual_validation_sample.csv  random sample to verify by hand (ground truth)\n"
        "04_figures/                   PNGs + figure_captions.txt (paste into the thesis)\n"
        "05_report/evaluation_report.txt  the written evaluation (answers the why-questions)\n"
        "05_report/index.html          same report with figures, open in a browser for screenshots\n"
        "run_config.json               settings used, for reproducibility\n", encoding="utf-8")
    print("\nanalysis done. Open:", D_REP / "index.html")
    print("Report            :", D_REP / "evaluation_report.txt")
    print("Figures           :", D_FIG)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", nargs="?", default="all", choices=["inventory", "run", "analyze", "all"])
    ap.add_argument("--limit", type=int)
    ap.add_argument("--workers", type=int)
    ap.add_argument("--rescan", action="store_true", help="ignore the old inventory and scan every APK again")
    ap.add_argument("--retry-failed", action="store_true", help="rerun apps that previously crashed, timed out or gave no result")
    a = ap.parse_args()
    if a.stage in ("inventory", "all"):
        stage_inventory(a.limit, a.rescan)
    if a.stage in ("run", "all"):
        stage_run(a.limit, a.workers, a.retry_failed)
    if a.stage in ("analyze", "all"):
        stage_analyze()


if __name__ == "__main__":
    main()