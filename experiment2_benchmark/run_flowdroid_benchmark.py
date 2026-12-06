#!/usr/bin/env python3
"""
run_flowdroid_benchmark.py - runs FlowDroid on the 14 benchmark apps (Experiment 2 baseline).

It uses EXACTLY the same FlowDroid settings as Configuration B in Datasets\\flowdroid_eval.py
(full SourcesAndSinks list, -d, non-strict resources.arsc, -ct 120 -dt 300 -rt 60 -pr NONE,
15-minute limit), because it imports that script's own functions instead of copying them.

Run in:  <thesis folder>\\Experiment2_Benchmark
    py run_flowdroid_benchmark.py              all 14 apps in apks_clean
    py run_flowdroid_benchmark.py --only B03   one app

Output:  flowdroid_bench\\logs\\<case>.log, flowdroid_bench\\xml\\<case>.xml
         results\\flowdroid_benchmark.csv        one row per app, with a verdict against ground_truth.csv
         results\\flowdroid_benchmark_pairs.csv  every source -> sink pair FlowDroid reported
"""
import argparse, csv, re, sys, time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "Datasets"))            # layout of the original thesis folder
sys.path.insert(0, str(HERE.parent / "experiment1_flowdroid"))  # layout of this repository
import flowdroid_eval as fe          # same jar, platforms, source/sink list, flags, timeouts, log parser

APKS = HERE / "apks_clean"
OUT = HERE / "flowdroid_bench"
LOGS, XMLS = OUT / "logs", OUT / "xml"
RES = HERE / "results"


def method_of(stmt):
    m = re.search(r"<([A-Za-z0-9_.$]+): [^ ]+ ([A-Za-z0-9_<>$]+)\(", stmt or "")
    return f"{m.group(1)}.{m.group(2)}" if m else "unknown"


def source_kind(stmt):
    if "android.location" in stmt:
        return "location"
    if "java.util.Locale" in stmt:
        return "locale (Flutter engine)"
    return "other"


def sink_kind(stmt, where):
    if "io.flutter" in where or "ByteArrayOutputStream" in stmt:
        return "platform channel (Flutter codec)"
    if "android.util.Log" in stmt:
        return "log"
    if "java.net" in stmt or "HttpURLConnection" in stmt or "java.io.OutputStream" in stmt:
        return "network"
    return "other"


def pairs_from_xml(case, xml):
    out = []
    if not xml.exists():
        return out
    try:
        root = ET.parse(xml).getroot()
    except Exception:
        return out
    for res in root.iter("Result"):
        sink, srcs = res.find("Sink"), res.find("Sources")
        if sink is None:
            continue
        s_stmt, s_where = sink.get("Statement", ""), sink.get("Method", "")
        for src in (srcs.findall("Source") if srcs is not None else []):
            stmt = src.get("Statement", "")
            out.append({"case": case,
                        "source_kind": source_kind(stmt), "source_api": method_of(stmt), "source_in": src.get("Method", ""),
                        "sink_kind": sink_kind(s_stmt, s_where), "sink_api": method_of(s_stmt), "sink_in": s_where})
    return out


def run_case(row):
    case = row["case"]
    apk = APKS / row["apk"]
    log, xml = LOGS / f"{case}.log", XMLS / f"{case}.xml"
    timed_out, note, runtime = False, "", 0.0
    if not apk.exists():
        return {"case": case, "status": "APK missing"}, []
    for attempt in range(2):
        t0 = time.time()
        timed_out, late = fe.run_flowdroid(fe.flowdroid_cmd(apk, xml), log)
        runtime = round(time.time() - t0, 1)
        text = log.read_text(errors="ignore")
        m = re.search(r"android-(\d+)[\\/]android\.jar does not exist", text)
        if m and attempt == 0 and fe.fix_platform(int(m.group(1))):
            note = f"android-{m.group(1)} jar missing, used android-{fe.substituted.get(int(m.group(1)), '?')}"
            continue
        break
    text = log.read_text(errors="ignore")
    info = fe.parse_log(text)
    status = fe.classify(text, timed_out, "")
    pairs = pairs_from_xml(case, xml)
    loc_net = sum(p["source_kind"] == "location" and p["sink_kind"] == "network" for p in pairs)
    loc_log = sum(p["source_kind"] == "location" and p["sink_kind"] == "log" for p in pairs)
    loc_chan = sum(p["source_kind"] == "location" and p["sink_kind"].startswith("platform channel") for p in pairs)
    locale = sum(p["source_kind"].startswith("locale") for p in pairs)
    flagged = (loc_net + loc_log) > 0          # FlowDroid reports the location reaching a real sink
    expected = row["leak_expected"] == "YES"
    if status != "completed":
        verdict = "no result"
    elif expected:
        verdict = "TP (found)" if flagged else "FN (missed)"
    else:
        verdict = "FP (false alarm)" if flagged else "TN (correct)"
    r = {"case": case, "category": row["category"], "flow": row["flow"], "obfuscated": row["obfuscated"],
         "leak_expected": row["leak_expected"], "status": status, "runtime_sec": runtime,
         "leaks_total": info["leaks"], "location_to_network": loc_net, "location_to_log": loc_log,
         "location_to_channel": loc_chan, "locale_engine_pairs": locale,
         "flowdroid_flags_planted_leak": "YES" if flagged else "NO", "verdict": verdict,
         "dataflow_timeout": info["dataflow_timeout_hit"], "note": note}
    print(f"  {case:5s} {status:10s} t={runtime:6.1f}s leaks={info['leaks'] or '-':>3}  "
          f"loc->net={loc_net} loc->log={loc_log} loc->channel={loc_chan}  -> {verdict}")
    return r, pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args()
    for d in (LOGS, XMLS, RES):
        d.mkdir(parents=True, exist_ok=True)
    fe.D_TOOLS.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader(open(HERE / "ground_truth.csv", encoding="utf-8")))
    rows = [r for r in rows if not a.only or r["case"].lower() == a.only.lower()]
    print(f"FlowDroid on {len(rows)} benchmark apps from {APKS} ({a.workers} at a time)")
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        results = list(ex.map(run_case, rows))
    runs = [r for r, _ in results]
    pairs = [p for _, ps in results for p in ps]
    suffix = f"_{a.only}" if a.only else ""
    with open(RES / f"flowdroid_benchmark{suffix}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(runs[0]))
        w.writeheader(); w.writerows(runs)
    if pairs:
        with open(RES / f"flowdroid_benchmark_pairs{suffix}.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(pairs[0]))
            w.writeheader(); w.writerows(pairs)
    tp = sum(r.get("verdict", "").startswith("TP") for r in runs)
    fn = sum(r.get("verdict", "").startswith("FN") for r in runs)
    fp = sum(r.get("verdict", "").startswith("FP") for r in runs)
    tn = sum(r.get("verdict", "").startswith("TN") for r in runs)
    print(f"\nTP={tp} FN={fn} FP={fp} TN={tn}   ->  results\\flowdroid_benchmark{suffix}.csv")


if __name__ == "__main__":
    main()
