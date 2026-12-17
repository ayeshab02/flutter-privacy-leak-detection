#!/usr/bin/env python3
"""
flutterleak.py - FlutterLeak, the combined static + dynamic privacy leak detector for Flutter Android apps.

One command runs the whole tool on one APK and prints a verdict:

    py flutterleak.py <app.apk> [--serial <adb-serial>] [--wait 15]

What it does, in order:
  1. STATIC HALF (in Ubuntu/WSL): Blutter reads the Dart code in libapp.so, then static_flutter.py
     looks for candidate flows (J = Java-only, D = Dart <-> Java across a platform channel).
  2. INSTRUMENT (in Ubuntu/WSL): patch_apks.py builds a copy of the APK with the Frida gadget and the hooks inside.
  3. DYNAMIC HALF (on the phone): the copy is installed and run with the fixed procedure
     (start, wait, Home, start again, wait, stop). The hooks record platform-channel messages, plain HTTP,
     Java HTTPS before encryption, DNS lookups and log messages. The laptop then looks for the phone's
     location (the canary) in what the app sent.
  4. COMBINE: the rule fixed before the thesis experiments decides the verdict:
         leak = the canary was seen at a sink
                OR (the static half flagged the app AND the run did not refute it)
         a static flag is refuted only if Dart called Java on an app channel (the code ran),
         the app used the network, and no canary appeared at any sink.

Run it from PowerShell (adb must work there). Ubuntu (WSL) must have Python 3, Java and git; the first run
installs the rest automatically (lief, androguard, uber-apk-signer, Blutter).

Options:
    --serial S        adb serial of the phone (not needed if only one phone is connected)
    --wait N          seconds the app runs in each of the two running phases (default 15)
    --static-only     skip the phone (steps 2 and 3)
    --keep-installed  leave the instrumented app on the phone afterwards
    --out DIR         where to write the report (default: flutterleak_results\\<package>_<date-time>)

The output folder holds report.txt, report.json, the static result, and the raw run log. The raw run files
(events.jsonl, logcat.txt) contain the phone's location: keep them private.
"""
import argparse, csv, http.server, json, os, re, socket, subprocess, sys, threading, time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def first_existing(*paths):
    for p in paths:
        if p.exists():
            return p
    raise SystemExit("Could not find: " + " or ".join(str(p) for p in paths))


# The tool reuses the exact scripts that produced the thesis results. It works both in the thesis folder
# and in the GitHub repository, whose folders have different names.
STATIC_PY = first_existing(ROOT / "GlassWing" / "static_flutter.py", ROOT / "static_analysis" / "static_flutter.py")
PATCH_PY = first_existing(ROOT / "Dynamic_Frida" / "patch_apks.py", ROOT / "dynamic_frida" / "patch_apks.py")
RW_DIR = first_existing(ROOT / "Experiment3_RealWorld", ROOT / "experiment3_realworld")
STEPS_SH = HERE / "wsl_steps.sh"
sys.path.insert(0, str(RW_DIR))
import run_realworld as rw  # noqa: E402  (adb helper, run procedure and analysis of the hook events)


def wsl_path(p):
    p = str(Path(p).resolve())
    if len(p) > 1 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def wsl(*args):
    """Run one step of wsl_steps.sh inside Ubuntu (or directly with bash when already on Linux)."""
    cmd = ["bash", str(STEPS_SH)] if os.name != "nt" else ["wsl", "-e", "bash", wsl_path(STEPS_SH)]
    r = subprocess.run(cmd + list(args), text=True, errors="ignore")
    if r.returncode != 0:
        raise SystemExit(f"step '{args[0]}' failed (see the messages above)")


def reference_apk():
    """An APK instrumented for Experiment 3, from which setup takes the Frida gadget and the hook bundle."""
    d = RW_DIR / "apks_frida"
    hit = (sorted(d.glob("R08_*.apk")) or sorted(d.glob("R03_*.apk"))) if d.exists() else []
    return hit[0] if hit else None


class Sink(http.server.BaseHTTPRequestHandler):
    """Local stand-in for the benchmark's test server, so benchmark apps can complete their requests."""
    def _ok(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    do_GET = do_POST = do_PUT = _ok

    def log_message(self, *a):
        pass


def start_sink(port=8080):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port)); s.close()
    except OSError:
        return None          # something already listens on 8080 (for example the benchmark's server.py)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def read_static(out):
    f = out / "static_result.csv"
    if not f.exists():
        return None
    row = next(csv.DictReader(open(f, encoding="utf-8")), None)
    det = {}
    j = out / "static_result.json"
    if j.exists():
        det = json.loads(j.read_text(encoding="utf-8")).get("APP", {})
    return row, det


def decide(static_flag, dyn):
    """The combination rule of the thesis (Section 4.3.1), applied to one app."""
    if dyn is None:
        return ("LEAK SUSPECTED" if static_flag else "NO LEAK FOUND",
                "static analysis only (no run on the phone)")
    d_flag = dyn["leak_observed"]
    exercised = dyn["dart_to_java_calls"] > 0
    sink_reached = dyn["network_used"]
    refuted = static_flag and not d_flag and exercised and sink_reached
    if d_flag and static_flag:
        return "LEAK", "static candidate confirmed at runtime"
    if d_flag:
        return "LEAK", "found only at runtime"
    if static_flag and not exercised:
        return "LEAK SUSPECTED", "static candidate kept: its code was not reached during the run"
    if refuted:
        return "NO LEAK FOUND", "static candidate refuted: channel code ran, network used, no location sent"
    if static_flag:
        return "LEAK SUSPECTED", "static candidate kept"
    return "NO LEAK FOUND", "no static candidate and nothing observed at runtime"


def run_phone(apk_instr, pkg, out, serial, wait, keep):
    devs = [l.split()[0] for l in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:]
            if l.strip().endswith("device")]
    rw.SERIAL = serial or (devs[0] if len(devs) == 1 else None)
    if not rw.SERIAL:
        raise SystemExit(f"Connect exactly one phone or pass --serial. adb sees: {devs or 'none'}")
    rw.APKS, rw.OUT = out, out
    rw.adb("logcat", "-G", "16M")
    canaries = rw.canaries_now()
    if not canaries:
        raise SystemExit("The phone reports no location. Turn location on (or start the fake location app), "
                         "open Google Maps once, then run again.")
    rw.adb("reverse", "tcp:8080", "tcp:8080")       # benchmark apps send to 127.0.0.1:8080 on the laptop
    sink = start_sink()
    print(f"  phone {rw.SERIAL}: installing and running {pkg} ({wait} s + Home + {wait} s)")
    state, events, _ = rw.run_app({"id": "APP", "package": pkg}, wait)
    if sink:
        sink.shutdown()
    if not keep:
        rw.adb("uninstall", pkg)
    if not events:
        if state.startswith("install failed"):
            print("  " + state)
            print("  Tip: turn off Play Protect scanning and 'Verify apps over USB', and accept the phone's install prompt.")
        return {"state": state, "hooks_loaded": "no", "leak_observed": False, "dart_to_java_calls": 0,
                "network_used": False}
    with open(out / "events.jsonl", "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    (out / "APP_logcat.txt").replace(out / "logcat.txt")
    res = rw.analyse(events, canaries)
    d2j = sum(1 for e in events if e.get("t") == "ch" and e.get("dir") == "dart->java"
              and not str(e.get("ch", "")).startswith("flutter/"))
    sinks = [n for n, k in (("plain HTTP", "canary_in_plain_http"), ("Java HTTPS", "canary_in_java_tls"),
                            ("Android log", "canary_in_log")) if res[k] == "yes"]
    net = int(res["plain_http_requests"]) + int(res["java_tls_writes"]) + int(res["dns_hosts_dart_threads"])
    return {"state": state, **res, "dart_to_java_calls": d2j, "network_used": net > 0,
            "leak_observed": bool(sinks), "leak_sinks": sinks}


def main():
    ap = argparse.ArgumentParser(description="FlutterLeak: combined static + dynamic privacy leak detection for one Flutter APK")
    ap.add_argument("apk")
    ap.add_argument("--serial")
    ap.add_argument("--wait", type=int, default=15)
    ap.add_argument("--static-only", action="store_true")
    ap.add_argument("--keep-installed", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()

    apk = Path(a.apk).resolve()
    if not apk.exists():
        raise SystemExit(f"APK not found: {apk}")
    t0 = time.time()
    tmp = Path(a.out).resolve() if a.out else HERE / "flutterleak_results" / ("run_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    tmp.mkdir(parents=True, exist_ok=True)

    print(f"FlutterLeak: {apk.name}")
    print("[0/4] checking the tools (the first run installs what is missing)")
    ref = reference_apk()
    wsl("setup", wsl_path(ref) if ref else "")

    print("[1/4] static half: reading the Dart and Java code")
    wsl("static", wsl_path(apk), wsl_path(tmp), wsl_path(STATIC_PY))
    pkg = (tmp / "package.txt").read_text(encoding="utf-8").strip()
    st = read_static(tmp)
    if st is None:
        raise SystemExit(f"The static half produced no result; see {tmp / 'static_log.txt'}")
    srow, _ = st
    static_flag = srow["static_flags_leak"] == "YES"

    dyn = None
    if not a.static_only:
        print("[2/4] instrumenting: adding Frida and the hooks to a copy of the APK")
        wsl("patch", wsl_path(apk), wsl_path(tmp), wsl_path(PATCH_PY))
        print("[3/4] dynamic half: running the app on the phone")
        dyn = run_phone(tmp / "APP_instrumented.apk", pkg, tmp, a.serial, a.wait, a.keep_installed)
    else:
        print("[2/4] and [3/4] skipped (--static-only)")

    print("[4/4] combining the two results")
    verdict, reason = decide(static_flag, dyn)

    final = Path(a.out).resolve() if a.out else HERE / "flutterleak_results" / f"{pkg}_{datetime.now():%Y%m%d_%H%M%S}"
    if final != tmp:
        tmp.rename(final)
    lines = ["FlutterLeak report", "=" * 60,
             f"App:      {pkg}", f"APK:      {apk.name}", f"Date:     {datetime.now():%Y-%m-%d %H:%M}", "",
             "STATIC HALF (reads the code)",
             f"  Dart code recovered:   {srow['dart_code_recovered']}",
             f"  App platform channels: {len([c for c in srow['app_channels'].split(';') if c])}"
             + (f"  ({srow['app_channels'][:120]})" if srow['app_channels'] else ""),
             f"  Candidate flows:       {srow['flow_kinds']}   (J = Java-only, D = across a channel)",
             f"  Static half flags a leak: {srow['static_flags_leak']}"]
    for f in re.findall(r"L[^;]*;->.+?->(?:network|log)", srow.get("java_cooccurrence", ""))[:5]:
        lines.append(f"    J (Java method -> sink): {f}")
    for f in [x for x in srow.get("dart_flows", "").split(";") if x][:5]:
        lines.append(f"    D (Dart function -> sink): {f}")
    lines += ["", "DYNAMIC HALF (runs the app)"]
    if dyn is None:
        lines.append("  not run (--static-only)")
    else:
        lines += [f"  Run:                     {dyn['state']}",
                  f"  Hooks loaded:            {dyn.get('hooks_loaded', 'no')}"]
        if dyn.get("hooks_loaded") == "yes":
            lines += [f"  App channel messages:    {dyn['app_channel_msgs']} on {dyn['app_channels']} channels",
                      f"  Dart -> Java calls:      {dyn['dart_to_java_calls']}",
                      f"  Location crossed a channel: {dyn['location_crossed_channel']}"
                      + (f"  ({dyn['location_channels']})" if dyn['location_channels'] else ""),
                      f"  Network: plain HTTP {dyn['plain_http_requests']}, Java HTTPS {dyn['java_tls_writes']}, "
                      f"hosts looked up from Dart {dyn['dns_hosts_dart_threads']}",
                      f"  Location seen leaving the app: "
                      + (", ".join(dyn["leak_sinks"]) if dyn["leak_observed"] else "no")]
    lines += ["", "VERDICT", f"  {verdict}", f"  Reason: {reason}", "",
              "Note: Dart's own HTTPS traffic cannot be read by this prototype, and the run does not tap the screen.",
              f"Time: {time.time() - t0:.0f} s     Output folder: {final}"]
    report = "\n".join(lines)
    print("\n" + report)
    (final / "report.txt").write_text(report + "\n", encoding="utf-8")
    keep = {k: v for k, v in (dyn or {}).items() if k not in ("canary_tls_line",)}
    (final / "report.json").write_text(json.dumps({"package": pkg, "apk": apk.name, "verdict": verdict, "reason": reason,
                                                   "static": srow, "dynamic": keep}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
