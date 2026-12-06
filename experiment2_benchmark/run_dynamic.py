#!/usr/bin/env python3
"""
run_dynamic.py - dynamic half of the thesis tool on the 14 benchmark apps (Experiment 2).

Every app runs with the same fixed procedure, WITHOUT any screen tap:
    install the Frida-instrumented APK  ->  start the app  ->  wait  ->  press Home  ->  start it again  ->  wait  ->  stop
The hooks inside the app (hooks.js, loaded by the Frida gadget) write their observations to logcat with the tag
FLUTTERDYN. This script collects them and decides, per app, whether the phone's location (the canary) reached a sink:
    net  a plaintext HTTP request from the app (Java or Dart) contains the canary
    log  a message the app wrote to the Android log contains the canary
It also records which app platform channels carried messages and whether the canary crossed a channel.

Run in:  <thesis folder>\\Experiment2_Benchmark   (server.py must be running in another window, as for check_benchmark.py)
    py run_dynamic.py --serial <adb-serial>             all 14 apps
    py run_dynamic.py --serial <adb-serial> --only B03  one app

Output:  results\\dynamic_results.csv  (one row per app)
         results\\dynamic\\<case>_events.jsonl  (every hook event)   results\\dynamic\\<case>_logcat.txt  (full logcat)
The clean apps are uninstalled first, because the instrumented copies are signed with a different key.
"""
import argparse, csv, json, re, subprocess, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
APKS = HERE / "apks_frida"
OUT = HERE / "results" / "dynamic"
SERIAL = None


def adb(*args):
    cmd = ["adb"] + (["-s", SERIAL] if SERIAL else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, errors="ignore")
    return (r.stdout + r.stderr).strip()


def canaries_now():
    out = adb("shell", "dumpsys", "location")
    can = set()
    for lat, lon in re.findall(r"Location\[\w+ (-?\d+\.\d+), ?(-?\d+\.\d+)", out):
        for v in (lat, lon):
            a, b = v.split(".")
            can.add(f"{a}.{b[:3]}")
    return sorted(can)


def launch(pkg):
    adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")


def run_app(row, wait):
    pkg = row["package"]
    apk = next(APKS.glob(f"{row['case']}_*.apk"), None)
    if apk is None:
        return "APK missing", []
    adb("uninstall", pkg)                                   # clean copy has another signature
    out = adb("install", "-g", str(apk))
    if "Success" not in out:
        print(f"  ! install problem: {out[-300:]}")
        return "install failed", []
    for p in ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"):
        adb("shell", "pm", "grant", pkg, f"android.permission.{p}")
    adb("shell", "am", "force-stop", pkg)
    adb("logcat", "-c")
    launch(pkg)
    time.sleep(wait)
    adb("shell", "input", "keyevent", "KEYCODE_HOME")       # same lifecycle step for every app, no taps
    time.sleep(3)
    launch(pkg)
    time.sleep(wait)
    adb("shell", "am", "force-stop", pkg)
    full = adb("logcat", "-d")
    (OUT / f"{row['case']}_logcat.txt").write_text(full, encoding="utf-8")
    events = []
    for line in full.splitlines():
        i = line.find("FLUTTERDYN")
        if i < 0:
            continue
        j = line.find("{", i)
        if j < 0:
            continue
        try:
            events.append(json.loads(line[j:]))
        except Exception:
            pass
    return "ran", events


def analyse(events, canaries):
    hit = lambda text: any(c in text for c in canaries)
    started = any(e.get("t") == "start" for e in events)
    ready = any(e.get("t") == "ready" for e in events)
    errors = [e.get("where", "") for e in events if e.get("t") == "error"]
    # network: join each request with the body chunks that followed on the same socket
    reqs, cur = [], {}
    for e in events:
        if e.get("t") != "net":
            continue
        if e["kind"] == "request":
            cur[e["fd"]] = {"line": e.get("line", ""), "ua": e.get("ua", ""), "txt": e.get("txt", "")}
            reqs.append(cur[e["fd"]])
        elif e["fd"] in cur:
            cur[e["fd"]]["txt"] += "\n" + e.get("txt", "")
    net_leaks = [r for r in reqs if hit(r["txt"])]
    logs = [e for e in events if e.get("t") == "log"]
    log_leaks = [e for e in logs if hit(e.get("msg", ""))]
    ch = [e for e in events if e.get("t") == "ch" and not str(e.get("ch", "")).startswith("flutter/")]
    app_ch = sorted({e["ch"] for e in ch if e.get("ch") not in ("?", None)})
    dart_calls = [e for e in ch if e.get("dir") == "dart->java"]
    methods = sorted({(e["s"][0] if e.get("s") else "") for e in dart_calls} - {""})
    crossed = any(hit(" ".join(e.get("s", []))) for e in ch)
    stacks = sorted({("Dart" if "Dart/" in r["ua"] else "Java" if "Dalvik" in r["ua"] else "other") for r in net_leaks})
    return {"hooks_loaded": "yes" if started and ready else ("partly" if started else "no"),
            "hook_errors": ";".join(errors),
            "app_channels_seen": ";".join(app_ch), "dart_to_java_calls": len(dart_calls),
            "methods_called": ";".join(methods), "canary_crossed_channel": "yes" if crossed else "no",
            "http_requests": len(reqs), "net_leak": "yes" if net_leaks else "no", "net_leak_stack": ";".join(stacks),
            "net_leak_line": (net_leaks[0]["line"] if net_leaks else ""),
            "log_leak": "yes" if log_leaks else "no",
            "log_leak_tag": ";".join(sorted({e.get("tag", "") for e in log_leaks}))}


def main():
    global SERIAL
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--serial")
    ap.add_argument("--wait", type=int, default=10)
    a = ap.parse_args()
    devs = [l.split()[0] for l in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:]
            if l.strip().endswith("device")]
    SERIAL = a.serial or (devs[0] if len(devs) == 1 else None)
    if not SERIAL:
        raise SystemExit(f"connect exactly one device or pass --serial. adb sees: {devs or 'none'}")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"device: {SERIAL}")
    print("forwarding port 8080 to the laptop:", adb("reverse", "tcp:8080", "tcp:8080") or "ok")
    adb("logcat", "-G", "16M")                              # larger log buffer, so early hook events are not pushed out
    canaries = canaries_now()
    if not canaries:
        raise SystemExit("The phone reports no last known location. Turn Location ON, open Google Maps once, run again.")
    (HERE / "results" / "canaries.json").write_text(json.dumps(canaries), encoding="utf-8")
    print(f"canary values: {len(canaries)} prefixes (not printed)")
    rows = list(csv.DictReader(open(HERE / "ground_truth.csv", encoding="utf-8")))
    rows = [r for r in rows if not a.only or r["case"].lower() == a.only.lower()]
    results = []
    for r in rows:
        print(f"\n=== {r['case']} {r['category']} ===")
        state, events = run_app(r, a.wait)
        with open(OUT / f"{r['case']}_events.jsonl", "w", encoding="utf-8") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")
        res = analyse(events, canaries)
        leak = res["net_leak"] == "yes" or res["log_leak"] == "yes"
        exp = r["leak_expected"] == "YES"
        verdict = ("TP (found)" if leak else "FN (missed)") if exp else ("FP (false alarm)" if leak else "TN (correct)")
        row = {"case": r["case"], "category": r["category"], "status": state, "events": len(events), **res,
               "dynamic_flags_leak": "YES" if leak else "NO", "leak_expected": r["leak_expected"], "verdict": verdict}
        results.append(row)
        print(f"  hooks={res['hooks_loaded']} events={len(events)} channels={res['app_channels_seen'] or '-'} "
              f"crossed={res['canary_crossed_channel']} http={res['http_requests']} net_leak={res['net_leak']}"
              f"{'(' + res['net_leak_stack'] + ')' if res['net_leak_stack'] else ''} log_leak={res['log_leak']} -> {verdict}")
    suffix = f"_{a.only}" if a.only else ""
    with open(HERE / "results" / f"dynamic_results{suffix}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0]))
        w.writeheader(); w.writerows(results)
    c = lambda p: sum(x["verdict"].startswith(p) for x in results)
    print(f"\nTP={c('TP')} FN={c('FN')} FP={c('FP')} TN={c('TN')}   ->  results\\dynamic_results{suffix}.csv")


if __name__ == "__main__":
    main()
