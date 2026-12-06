#!/usr/bin/env python3
"""
run_realworld.py - Experiment 3: the dynamic half of the thesis tool on a random sample of real Flutter apps.

Same fixed procedure as on the benchmark (no screen taps), with longer waits because real apps start more slowly:
    install the Frida-instrumented APK -> start -> wait -> Home -> start again -> wait -> stop
The hooks (hooks_rw.js) record channel messages (with strings and coordinate-like numbers), plaintext HTTP,
Java HTTPS plaintext (Conscrypt SSL_write), DNS lookups with the thread that made them, and log messages.
The canary is the location the phone reports (a FAKE location set with a mock-location app).

Run in:  <thesis folder>\\Experiment3_RealWorld   (no local server needed: real apps talk to their own servers)
    py run_realworld.py --serial <adb-serial>             all apps in exp3_sample.csv
    py run_realworld.py --serial <adb-serial> --only R03  one app
Output:  results\\realworld_results.csv, results\\<id>_events.jsonl, results\\<id>_logcat.txt
"""
import argparse, csv, json, re, subprocess, time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
APKS = HERE / "apks_frida"
OUT = HERE / "results"
SERIAL = None


def adb(*args, timeout=180):
    cmd = ["adb"] + (["-s", SERIAL] if SERIAL else []) + list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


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
    apk = next(APKS.glob(f"{row['id']}_*.apk"), None)
    if apk is None:
        return "APK missing", [], ""
    adb("uninstall", pkg)
    out = adb("install", "-g", str(apk), timeout=300)
    if "Success" not in out:
        return "install failed: " + out[-200:].replace("\n", " "), [], ""
    adb("shell", "am", "force-stop", pkg)
    adb("logcat", "-c")
    launch(pkg)
    time.sleep(wait)
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    time.sleep(3)
    launch(pkg)
    time.sleep(wait)
    pid_alive = adb("shell", "pidof", pkg)
    adb("shell", "am", "force-stop", pkg)
    full = adb("logcat", "-d")
    (OUT / f"{row['id']}_logcat.txt").write_text(full, encoding="utf-8")
    events = []
    for line in full.splitlines():
        i = line.find("FLUTTERDYN")
        j = line.find("{", i) if i >= 0 else -1
        if j >= 0:
            try:
                events.append(json.loads(line[j:]))
            except Exception:
                pass
    crashed = bool(re.search(r"(FATAL EXCEPTION|Fatal signal).*", full)) and (pkg in full)
    state = "ran" + (" (crash seen)" if crashed and not pid_alive.strip() else "")
    return state, events, full


def is_dart_thread(name):
    n = (name or "").lower()
    return n.startswith("dart") or "flutter" in n or n.startswith("io.flutter")


def analyse(events, canaries):
    hit = lambda text: any(c in text for c in canaries)
    hit_num = lambda nums: any(c in f"{v:.6f}" for v in nums for c in canaries)
    started = any(e.get("t") == "start" for e in events)
    ch = [e for e in events if e.get("t") == "ch" and not str(e.get("ch", "")).startswith("flutter/")]
    app_ch = sorted({e["ch"] for e in ch if e.get("ch") not in ("?", None)})
    crossed = any(hit(" ".join(e.get("s", []))) or hit_num(e.get("d", [])) for e in ch)
    loc_channels = sorted({e.get("ch", "?") for e in ch if hit(" ".join(e.get("s", []))) or hit_num(e.get("d", []))})
    net = [e for e in events if e.get("t") == "net" and e.get("kind") == "request"]
    tls = [e for e in events if e.get("t") == "tls"]
    logs = [e for e in events if e.get("t") == "log"]
    dns = [e for e in events if e.get("t") == "dns"]
    hosts_dart = sorted({e["host"] for e in dns if is_dart_thread(e.get("thread"))})
    hosts_java = sorted({e["host"] for e in dns if not is_dart_thread(e.get("thread"))})
    leak_net = [e for e in net if hit(e.get("txt", ""))]
    leak_tls = [e for e in tls if hit(e.get("txt", ""))]
    leak_log = [e for e in logs if hit(e.get("msg", ""))]
    threads = Counter(e.get("thread", "") for e in dns)
    return {"hooks_loaded": "yes" if started else "no",
            "tls_hooked": "yes" if any(e.get("t") == "tls_hooked" for e in events) else "no",
            "app_channels": len(app_ch), "app_channel_names": ";".join(app_ch[:15]),
            "app_channel_msgs": len(ch),
            "location_crossed_channel": "yes" if crossed else "no", "location_channels": ";".join(loc_channels),
            "dns_hosts_dart_threads": len(hosts_dart), "dns_hosts_other_threads": len(hosts_java),
            "hosts_dart": ";".join(hosts_dart[:20]), "hosts_other": ";".join(hosts_java[:20]),
            "dns_threads": ";".join(f"{k}:{v}" for k, v in threads.most_common(8)),
            "plain_http_requests": len(net), "java_tls_writes": len(tls), "log_msgs": len(logs),
            "canary_in_plain_http": "yes" if leak_net else "no",
            "canary_in_java_tls": "yes" if leak_tls else "no",
            "canary_in_log": "yes" if leak_log else "no",
            "canary_tls_line": (leak_tls[0].get("line", "")[:150] if leak_tls else ""),
            "canary_log_tag": ";".join(sorted({e.get("tag", "") for e in leak_log}))}


def main():
    global SERIAL
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--serial")
    ap.add_argument("--wait", type=int, default=20)
    a = ap.parse_args()
    devs = [l.split()[0] for l in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:]
            if l.strip().endswith("device")]
    SERIAL = a.serial or (devs[0] if len(devs) == 1 else None)
    if not SERIAL:
        raise SystemExit(f"connect exactly one device or pass --serial. adb sees: {devs or 'none'}")
    OUT.mkdir(parents=True, exist_ok=True)
    adb("logcat", "-G", "16M")
    canaries = canaries_now()
    if not canaries:
        raise SystemExit("The phone reports no location. Start the fake location app, open Google Maps once, run again.")
    (OUT / "canaries.json").write_text(json.dumps(canaries), encoding="utf-8")
    print(f"device: {SERIAL}; canary values: {len(canaries)} prefixes (not printed)")
    rows = list(csv.DictReader(open(HERE / "exp3_sample.csv", encoding="utf-8")))
    rows = [r for r in rows if not a.only or r["id"].lower() == a.only.lower()]
    results = []
    for r in rows:
        print(f"\n=== {r['id']} {r['package']} ===")
        state, events, _ = run_app(r, a.wait)
        with open(OUT / f"{r['id']}_events.jsonl", "w", encoding="utf-8") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")
        res = analyse(events, canaries) if events else {}
        row = {"id": r["id"], "package": r["package"], "status": state, "events": len(events), **res}
        results.append(row)
        if res:
            print(f"  {state}: hooks={res['hooks_loaded']} app_channels={res['app_channels']} msgs={res['app_channel_msgs']} "
                  f"location_crossed={res['location_crossed_channel']} hosts(dart/other)={res['dns_hosts_dart_threads']}/"
                  f"{res['dns_hosts_other_threads']} java_tls={res['java_tls_writes']} "
                  f"canary: http={res['canary_in_plain_http']} tls={res['canary_in_java_tls']} log={res['canary_in_log']}")
        else:
            print(f"  {state}: no hook events")
        adb("uninstall", r["package"])
    keys = sorted({k for x in results for k in x}, key=lambda k: list(results[0]).index(k) if k in results[0] else 99)
    suffix = f"_{a.only}" if a.only else ""
    with open(OUT / f"realworld_results{suffix}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader(); w.writerows(results)
    print(f"\n-> results\\realworld_results{suffix}.csv")


if __name__ == "__main__":
    main()
