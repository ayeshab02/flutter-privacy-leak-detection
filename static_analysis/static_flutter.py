#!/usr/bin/env python3
"""
static_flutter.py - static half of the thesis tool (Experiment 2).

For each benchmark app it combines two static views:
  * Dart side: Blutter output (pp.txt object pool + asm/*.dart pseudo-assembly)
  * Java side: the APK's DEX code, read with androguard

and reports candidate privacy flows of two kinds:
  J  (Java-only)       a Java/Kotlin method that calls a sensitive source and, in the same method or in a
                       Runnable it creates and starts, a network or log sink (co-occurrence, not data flow)
  D  (cross-language)  a Dart function that reads a value from an app platform channel whose Java handler
                       calls a sensitive source, and later in the same function (or an app function it calls)
                       sends data out: through Dart's HTTP client, or back over a channel whose Java handler
                       calls a network or log sink

Usage (inside Ubuntu, after run_blutter_all.sh):
  python3 static_flutter.py --apks ".../Experiment2_Benchmark/apks_clean" --blutter ~/bench_work
                            --out ".../Experiment2_Benchmark/results/static_results.csv"
                            --ground-truth ".../Experiment2_Benchmark/ground_truth.csv"
Needs: pip install androguard   (Blutter output folders may be named <case> or <case>_out)
Case id = APK file name up to the first "_" (e.g. B03_b03_dart_network.apk -> B03).
"""
import argparse, csv, json, re, sys, time
from pathlib import Path

SOURCE_APIS = ("Landroid/location/LocationManager;->getLastKnownLocation",
               "Landroid/location/LocationManager;->requestLocationUpdates",
               "Landroid/location/LocationManager;->getCurrentLocation",
               "Landroid/location/Location;->getLatitude",
               "Landroid/location/Location;->getLongitude",
               "Landroid/telephony/TelephonyManager;->getDeviceId",
               "Landroid/telephony/TelephonyManager;->getImei",
               "Landroid/telephony/TelephonyManager;->getLine1Number",
               "Landroid/telephony/TelephonyManager;->getSubscriberId",
               # Google Play services location (used by location plugins in real apps; added for Experiment 3)
               "Lcom/google/android/gms/location/FusedLocationProviderClient;->getLastLocation",
               "Lcom/google/android/gms/location/FusedLocationProviderClient;->getCurrentLocation",
               "Lcom/google/android/gms/location/FusedLocationProviderClient;->requestLocationUpdates",
               "Lcom/google/android/gms/location/LocationResult;->getLastLocation")
NET_APIS = ("Ljava/net/HttpURLConnection;", "Ljava/net/URLConnection;->getOutputStream",
            "Ljava/net/URL;->openConnection", "Ljava/net/Socket;", "Lokhttp3/")
LOG_APIS = ("Landroid/util/Log;->d", "Landroid/util/Log;->i", "Landroid/util/Log;->v",
            "Landroid/util/Log;->w", "Landroid/util/Log;->e")
KNOWN_PUB = {"flutter", "http", "http_parser", "async", "collection", "meta", "typed_data", "path",
             "source_span", "string_scanner", "term_glyph", "vector_math", "web", "characters",
             "material_color_utilities", "sky_engine", "cupertino_icons", "clock", "fake_async", "matcher",
             "stack_trace", "stream_channel", "boolean_selector", "leak_tracker", "vm_service"}


# ----------------------------------------------------------------- Dart side (Blutter)
def app_channels(pp_text):
    """App platform channels declared in the object pool: (type, name), system channels (flutter/...) excluded."""
    out = []
    for m in re.finditer(r"Obj!(MethodChannel|EventChannel|BasicMessageChannel|OptionalMethodChannel)(?:<[^>]*>)?@\w+ : \{\s*\n\s*off_[0-9a-f]+: \"([^\"]+)\"", pp_text):
        if not m.group(2).startswith("flutter/"):
            out.append((m.group(1), m.group(2)))
    return sorted(set(out))


def app_package(pp_text, asm_dir):
    counts = {}
    for m in re.finditer(r"\[package:([A-Za-z0-9_]+)/", pp_text):
        if m.group(1) not in KNOWN_PUB:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    for pkg in sorted(counts, key=counts.get, reverse=True):
        if (asm_dir / pkg).is_dir():
            return pkg
    return None


FUNC_RE = re.compile(r"^  (?:\[closure\] )?(?:static )?(?:_ |[\w<>?, ]+ )?(\w+)\(.*\{\s*$")


def parse_functions(dart_file):
    """{function name: [instruction comment lines]} for one Blutter asm file."""
    funcs, cur = {}, None
    for line in dart_file.read_text(errors="ignore").splitlines():
        m = FUNC_RE.match(line)
        if m and not line.startswith("    "):
            cur = m.group(1)
            funcs.setdefault(cur, [])
            continue
        if cur and line.startswith("  }"):
            cur = None
            continue
        if cur and line.startswith("    // 0x"):
            funcs[cur].append(line.split(":", 1)[1].strip())
    return funcs


def events(lines):
    """Ordered list of Dart events in one function."""
    ev, has_url = [], any(re.search(r'"https?://', l) for l in lines)
    sends = 0
    for l in lines:
        nargs = None
        m = re.search(r"r4 = const \[0x1, (0x[0-9a-f]+)", l)
        if m:
            last_nargs = int(m.group(1), 16)
        if re.search(r"r0 = invokeMethod\(\)", l):
            ev.append(("write" if locals().get("last_nargs", 2) >= 3 else "read", "invokeMethod"))
        elif re.search(r"r0 = receiveBroadcastStream\(\)", l):
            ev.append(("read", "EventChannel"))
        elif re.search(r"r0 = send\(\)", l) and any("BasicMessageChannel" in x for x in lines):
            ev.append(("read" if sends == 0 else "write", "BasicMessageChannel.send"))
            sends += 1
        elif re.search(r"r0 = (post|put|patch|get)\(\)", l) and has_url:
            ev.append(("dart_net", re.search(r"r0 = (\w+)\(\)", l).group(1)))
        else:
            m = re.search(r"r0 = (\w+)\(\)", l)
            if m:
                ev.append(("call", m.group(1)))
    return ev


def flatten(name, funcs, depth=0, seen=None):
    seen = seen or set()
    if name in seen or depth > 3 or name not in funcs:
        return []
    seen = seen | {name}
    out = []
    for e in events(funcs[name]):
        if e[0] == "call" and e[1] in funcs:
            out += flatten(e[1], funcs, depth + 1, seen)
        elif e[0] != "call":
            out.append(e)
    return out


def dart_flows(blutter_dir):
    pp = (blutter_dir / "pp.txt").read_text(errors="ignore")
    asm = blutter_dir / "asm"
    channels = app_channels(pp)
    urls = sorted(set(re.findall(r'String: "(https?://[^"]+)"', pp)))
    pkg = app_package(pp, asm)
    funcs = {}
    if pkg:
        for f in (asm / pkg).rglob("*.dart"):
            funcs.update(parse_functions(f))
    n_lines = sum(len(v) for v in funcs.values())
    flows = []
    for fn in funcs:
        seq = flatten(fn, funcs)
        for i, e in enumerate(seq):
            if e[0] != "read":
                continue
            later = seq[i + 1:]
            if any(x[0] == "dart_net" for x in later):
                flows.append({"function": fn, "read": e[1], "sink": "dart_http"})
            if any(x[0] == "write" for x in later):
                flows.append({"function": fn, "read": e[1], "sink": "channel_to_java"})
    # keep one entry per (function, sink)
    uniq = {(f["function"], f["sink"]): f for f in flows}
    return {"package": pkg, "dart_recovered": n_lines > 0, "dart_instr": n_lines,
            "channels": channels, "urls": urls, "flows": list(uniq.values())}


# ----------------------------------------------------------------- Java side (DEX)
def java_side(apk, channel_names):
    from loguru import logger
    logger.remove()
    from androguard.misc import AnalyzeAPK
    a, d, dx = AnalyzeAPK(str(apk))

    def apis(m):
        return [f"{c.class_name}->{c.name}" for _, c, _ in m.get_xref_to()]

    def runnables(m):
        """run() methods of classes instantiated in m, if m starts a Thread or uses an executor."""
        called = apis(m)
        if not any(x.startswith("Ljava/lang/Thread;->start") or "Executor" in x for x in called):
            return []
        out = []
        for _, c, _ in m.get_xref_to():
            if c.name == "<init>" and not c.is_external():
                out += [r for r in dx.find_methods(classname=re.escape(c.class_name), methodname="^run$")]
        return out

    def summary(m):
        called = apis(m)
        for r in runnables(m):
            called += apis(r)
        return {"source": any(x.startswith(SOURCE_APIS) for x in called),
                "net": any(x.startswith(NET_APIS) for x in called),
                "log": any(x.startswith(LOG_APIS) for x in called)}

    # registration methods: reference an app channel name; handlers: app classes instantiated there
    reg, handlers = set(), set()
    for name in channel_names:
        for sa in dx.find_strings("^" + re.escape(name) + "$"):
            for _, m in sa.get_xref_from():
                reg.add(m)
    for m in reg:
        for _, c, _ in m.get_xref_to():
            if c.name == "<init>" and not c.is_external():
                handlers.add(c.class_name)
    # app classes that read a sensitive source (the Flutter engine reads none); this also covers handlers
    # that R8 inlined or merged away from the registration method
    src_classes = set()
    for ca in dx.get_classes():
        if ca.is_external():
            continue
        if any(any(x.startswith(SOURCE_APIS) for x in apis(m)) for m in ca.get_methods() if not m.is_external()):
            src_classes.add(ca.name)
    hsum = {"source": bool(src_classes), "net": False, "log": False}
    # sinks are only counted in the handler classes that read the source (and the Runnables they start):
    # classes created at registration also include renamed Flutter engine classes, which log on errors
    for cname in src_classes:
        for m in dx.find_methods(classname=re.escape(cname)):
            if m.is_external():
                continue
            s = summary(m)
            hsum["net"] = hsum["net"] or s["net"]
            hsum["log"] = hsum["log"] or s["log"]
    handlers |= src_classes
    # J: source and sink co-occur in one app method (plus the Runnables it starts)
    j_flows = []
    for ca in dx.get_classes():
        if ca.is_external():
            continue
        for m in ca.get_methods():
            if m.is_external():
                continue
            if not any(x.startswith(SOURCE_APIS) for x in apis(m)):
                continue
            s = summary(m)
            if s["net"] or s["log"]:
                j_flows.append({"method": f"{m.class_name}->{m.name}", "sink": "network" if s["net"] else "log"})
    return {"handler_classes": len(handlers), "handler_source": hsum["source"], "handler_net": hsum["net"],
            "handler_log": hsum["log"], "j_flows": j_flows}


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apks", required=True)
    ap.add_argument("--blutter", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ground-truth")
    a = ap.parse_args()
    gt = {}
    if a.ground_truth:
        gt = {r["case"]: r for r in csv.DictReader(open(a.ground_truth, encoding="utf-8"))}
    rows, details = [], {}
    for apk in sorted(Path(a.apks).glob("*.apk")):
        case = apk.name.split("_")[0]
        bdir = Path(a.blutter) / case
        if not (bdir / "pp.txt").exists():               # run_blutter_all.sh keeps results in <case>_out
            bdir = Path(a.blutter) / f"{case}_out"
        t0 = time.time()
        if (bdir / "pp.txt").exists():
            dart = dart_flows(bdir)
        else:   # Blutter could not read this app: Java-side analysis only
            dart = {"package": None, "dart_recovered": False, "dart_instr": 0, "channels": [], "urls": [], "flows": []}
        java = java_side(apk, [n for _, n in dart["channels"]])
        # D needs a Java-side source behind the channel. A channel_to_java flow also needs Java-side evidence
        # that the data can leave: a network call in a source-reading class, or a J co-occurrence.
        # (Class-level log calls are not used: R8 merges Flutter-engine lambdas, which log, into app classes.)
        d_flows = [f for f in dart["flows"] if java["handler_source"] and
                   (f["sink"] == "dart_http" or java["handler_net"] or java["j_flows"])]
        flagged = bool(d_flows or java["j_flows"])
        kinds = ("J" if java["j_flows"] else "") + ("D" if d_flows else "")
        r = {"case": case, "status": "ok", "seconds": round(time.time() - t0, 1),
             "dart_code_recovered": "yes" if dart["dart_recovered"] else "no",
             "app_channels": ";".join(f"{t}:{n}" for t, n in dart["channels"]),
             "dart_flows": ";".join(f"{f['function']}->{f['sink']}" for f in d_flows),
             "java_cooccurrence": ";".join(f"{f['method']}->{f['sink']}" for f in java["j_flows"]),
             "handler_has_source": java["handler_source"], "handler_has_net": java["handler_net"],
             "flow_kinds": kinds or "-",
             "static_flags_leak": "YES" if flagged else "NO"}
        if case in gt:
            exp = gt[case]["leak_expected"] == "YES"
            r["leak_expected"] = gt[case]["leak_expected"]
            r["verdict"] = ("TP (found)" if flagged else "FN (missed)") if exp else ("FP (false alarm)" if flagged else "TN (correct)")
        rows.append(r)
        details[case] = {"dart": dart, "java": java}
        print(f"  {case:5s} dart={r['dart_code_recovered']:3s} kinds={r['flow_kinds']:3s} -> {r.get('verdict', r['static_flags_leak'])}")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fields = sorted({k for r in rows for k in r}, key=lambda k: list(rows[0]).index(k) if k in rows[0] else 99)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    out.with_suffix(".json").write_text(json.dumps(details, indent=1, default=str), encoding="utf-8")
    if gt:
        c = lambda p: sum(r.get("verdict", "").startswith(p) for r in rows)
        print(f"\nTP={c('TP')} FN={c('FN')} FP={c('FP')} TN={c('TN')}  ->  {out}")


if __name__ == "__main__":
    main()
