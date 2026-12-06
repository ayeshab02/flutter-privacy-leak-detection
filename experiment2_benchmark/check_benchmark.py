#!/usr/bin/env python3
"""
check_benchmark.py - installs and runs every benchmark APK on a phone or emulator and checks
that each planted leak reaches the local server (and that the negative cases do not).
This validates the benchmark itself before any tool is evaluated on it.

Run in:  <thesis folder>\\Experiment2_Benchmark
  1. connect ONE device (phone with USB debugging, or the emulator); turn location ON on a phone
  2. in another window:  cd server ; py server.py
  3. py check_benchmark.py                    (all apps)
     py check_benchmark.py --only B03         (one app)
     py check_benchmark.py --serial <id>      (if more than one device is connected)

On the emulator the canary is a fixed fake location (37.4220, -122.0841).
On a real phone the canary is the phone's own last known location, read with
"adb shell dumpsys location" (it never leaves the laptop: the apps send to 127.0.0.1,
which "adb reverse" forwards over USB to server.py).

Writes results\\benchmark_check.csv and results\\canaries.json
"""
import argparse, csv, json, re, subprocess, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = HERE / "results" / "server_log.jsonl"
CANARY_FILE = HERE / "results" / "canaries.json"
EMU_LAT, EMU_LON = "37.4220", "-122.0841"
SERIAL = None


def adb(*args, check=False):
    cmd = ["adb"] + (["-s", SERIAL] if SERIAL else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, errors="ignore")
    if check and r.returncode != 0:
        raise SystemExit(f"{' '.join(cmd)} failed:\n{r.stdout}{r.stderr}")
    return (r.stdout + r.stderr).strip()


def server_records():
    if not LOG.exists():
        return []
    return [json.loads(l) for l in LOG.read_text(encoding="utf-8").splitlines() if l.strip()]


def is_emulator():
    return SERIAL.startswith("emulator-")


def phone_location_canaries():
    """Last known locations from the phone, as 'lat,lon' prefixes with 3 decimals."""
    out = adb("shell", "dumpsys", "location")
    pairs = re.findall(r"Location\[\w+ (-?\d+\.\d+), ?(-?\d+\.\d+)", out)
    can = set()
    for lat, lon in pairs:
        for v in (lat, lon):
            a, b = v.split(".")
            can.add(f"{a}.{b[:3]}")
    return sorted(can)


def set_location():
    if is_emulator():
        if "OK" not in adb("emu", "geo", "fix", EMU_LON, EMU_LAT):
            print("  ! could not set the emulator location; set it in Extended controls > Location")


def tap_center():
    out = adb("shell", "wm", "size")
    try:
        w, h = [int(x) for x in out.split(":")[-1].strip().split("x")]
    except Exception:
        w, h = 1080, 1920
    adb("shell", "input", "tap", str(w // 2), str(h // 2))


def leak_paths(records, canaries):
    return {r["path"].strip("/") for r in records if any(c in (r.get("body", "") + " " + r.get("path", "")) for c in canaries)}


def run_case(row, wait):
    pkg, apk = row["package"], HERE / "apks" / row["apk"]
    if not apk.exists():
        return "APK missing", 0
    out = adb("install", "-r", "-g", str(apk))
    if "Success" not in out:
        print(f"  ! install problem: {out[-300:]}")
        print("    On Xiaomi/Oppo/Realme phones enable 'Install via USB' and 'USB debugging (Security settings)'")
        print("    or 'Disable permission monitoring' in Developer options, then run again.")
        return "install failed", 0
    for p in ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"):
        adb("shell", "pm", "grant", pkg, f"android.permission.{p}")
    set_location()
    adb("logcat", "-c")
    adb("shell", "am", "force-stop", pkg)
    adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
    time.sleep(wait)
    mark = len(server_records())                      # requests seen before any user action
    if row.get("trigger") == "tap":                   # hidden-path case: the user taps the screen
        tap_center()
        time.sleep(wait)
    if row.get("trigger") == "pause_resume":          # lifecycle case: pause, then resume
        adb("shell", "input", "keyevent", "KEYCODE_HOME")
        time.sleep(3)
        adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
        time.sleep(wait)
    adb("shell", "am", "force-stop", pkg)
    return "ran", mark


def main():
    global SERIAL
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--serial", help="device id from 'adb devices' (needed if more than one is connected)")
    ap.add_argument("--wait", type=int, default=10, help="seconds to let each app run")
    a = ap.parse_args()

    devs = [l.split()[0] for l in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:]
            if l.strip().endswith("device")]
    if a.serial:
        SERIAL = a.serial
    elif len(devs) == 1:
        SERIAL = devs[0]
    else:
        raise SystemExit(f"connect exactly one device or pass --serial. adb sees: {devs or 'none'}")
    print(f"device: {SERIAL} ({'emulator' if is_emulator() else 'real phone'})")

    print("forwarding port 8080 to the laptop:", adb("reverse", "tcp:8080", "tcp:8080") or "ok")
    if is_emulator():
        canaries = [EMU_LAT[:6], EMU_LON[:6]]
    else:
        canaries = phone_location_canaries()
        if not canaries:
            raise SystemExit("The phone reports no last known location. Turn Location ON, open Google Maps once\n"
                             "until it shows where you are, then run this again.")
    CANARY_FILE.parent.mkdir(exist_ok=True)
    CANARY_FILE.write_text(json.dumps(canaries), encoding="utf-8")   # server.py reads this to flag leaks
    print("canary values:", canaries)

    rows = list(csv.DictReader(open(HERE / "ground_truth.csv", encoding="utf-8")))
    rows = [r for r in rows if not a.only or r["case"].lower() == a.only.lower()]
    out = []
    for r in rows:
        print(f"\n=== {r['case']} {r['category']} ===")
        before = len(server_records())
        state, mark = run_case(r, a.wait)
        allnew = [x for x in server_records()[before:] if x.get("case") == r["case"]]
        pre = [x for x in server_records()[before:mark] if x.get("case") == r["case"]] if mark else []
        vias = leak_paths(allnew, canaries)
        logtxt = adb("logcat", "-d", "-s", "bench:D")
        if any(c in logtxt for c in canaries):
            vias.add("log")
        before_action = bool(leak_paths(pre, canaries)) if r.get("trigger") == "tap" else False
        if any("no-location" in x.get("body", "") for x in allnew) or "no-location" in logtxt:
            print("  ! the app could not read a location; turn Location ON and open Google Maps once")
        leaked = bool(vias)
        ok = state == "ran" and leaked == (r["leak_expected"] == "YES") and not before_action
        print(f"  requests={len(allnew)} leak_observed={leaked} via={';'.join(sorted(vias)) or '-'} "
              f"expected={r['leak_expected']} -> {'OK' if ok else 'CHECK'}")
        out.append({"case": r["case"], "category": r["category"], "trigger": r.get("trigger", "start"),
                    "leak_expected": r["leak_expected"], "leak_before_user_action": "YES" if before_action else "NO",
                    "requests": len(allnew), "leak_observed": "YES" if leaked else "NO",
                    "via": ";".join(sorted(vias)), "status": state, "benchmark_valid": "OK" if ok else "CHECK"})
    with open(HERE / "results" / "benchmark_check.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    bad = [o["case"] for o in out if o["benchmark_valid"] != "OK"]
    print(f"\nresults\\benchmark_check.csv written. {len(out) - len(bad)}/{len(out)} OK" + (f"; check: {bad}" if bad else ""))


if __name__ == "__main__":
    main()
