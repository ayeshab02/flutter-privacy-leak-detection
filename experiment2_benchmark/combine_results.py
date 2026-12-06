#!/usr/bin/env python3
"""
combine_results.py - the combined (static + dynamic) verdict of the thesis tool on the 14 benchmark apps.

Inputs:  results\\static_results.csv   (static_flutter.py)      results\\dynamic_results.csv  (run_dynamic.py)
Output:  results\\combined_results.csv  and a printed summary of all four configurations

Rule (fixed before the dynamic run, see the lab log of 6 Dec 02:40):
    combined flags an app  =  the dynamic run saw the canary at a sink
                          OR (the static half flagged it AND the dynamic run did not refute it)
    the dynamic run REFUTES a static flag only when it exercised the app's channel code and reached a sink,
    yet no canary appeared there:
        at least one Dart -> Java call on an app channel  (the code behind the static candidate ran)
        AND at least one HTTP request from the app        (a sink was reached)
        AND no canary at any sink
    A static flag whose path the run never reached (no app-channel call) is KEPT: the run gives no evidence
    against it. This is how hidden paths found statically survive a run without taps.

Run in <thesis folder>\\Experiment2_Benchmark:   py combine_results.py
"""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"


def load(name):
    return {r["case"]: r for r in csv.DictReader(open(RES / name, encoding="utf-8"))}


def verdict(flag, expected):
    if expected:
        return "TP (found)" if flag else "FN (missed)"
    return "FP (false alarm)" if flag else "TN (correct)"


def metrics(rows, key):
    tp = sum(r[key].startswith("TP") for r in rows); fp = sum(r[key].startswith("FP") for r in rows)
    fn = sum(r[key].startswith("FN") for r in rows); tn = sum(r[key].startswith("TN") for r in rows)
    p = tp / (tp + fp) if tp + fp else None
    rc = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * rc / (p + rc) if p and rc else 0.0
    fnr = fn / (tp + fn) if tp + fn else None
    return tp, fp, fn, tn, p, rc, f1, fnr


def main():
    st, dy = load("static_results.csv"), load("dynamic_results.csv")
    rows = []
    for case in st:
        s, d = st[case], dy[case]
        expected = s["leak_expected"] == "YES"
        s_flag = s["static_flags_leak"] == "YES"
        d_flag = d["dynamic_flags_leak"] == "YES"
        exercised = int(d["dart_to_java_calls"] or 0) > 0
        sink_reached = int(d["http_requests"] or 0) > 0
        refuted = s_flag and not d_flag and exercised and sink_reached
        kept_unexercised = s_flag and not d_flag and not exercised
        c_flag = d_flag or (s_flag and not refuted)
        if d_flag and s_flag:
            reason = "static candidate confirmed at runtime"
        elif d_flag:
            reason = "found only at runtime"
        elif kept_unexercised:
            reason = "static candidate kept: path not reached at runtime"
        elif refuted:
            reason = "static candidate refuted: channel code ran, sink reached, no canary"
        elif s_flag:
            reason = "static candidate kept"
        else:
            reason = "no static candidate, nothing at runtime"
        rows.append({"case": case, "category": s.get("category", d.get("category", "")), "leak_expected": s["leak_expected"],
                     "static": "YES" if s_flag else "NO", "dynamic": "YES" if d_flag else "NO",
                     "app_channel_calls": d["dart_to_java_calls"], "http_requests": d["http_requests"],
                     "combined": "YES" if c_flag else "NO", "reason": reason,
                     "static_verdict": s["verdict"], "dynamic_verdict": d["verdict"],
                     "combined_verdict": verdict(c_flag, expected)})
    with open(RES / "combined_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    for r in rows:
        print(f"  {r['case']:5s} static={r['static']:3s} dynamic={r['dynamic']:3s} -> combined={r['combined']:3s} "
              f"{r['combined_verdict']:16s} ({r['reason']})")
    print()
    fmt = lambda v: "n/a" if v is None else f"{v:.2f}"
    for name, key in (("Static only", "static_verdict"), ("Dynamic only", "dynamic_verdict"), ("Combined", "combined_verdict")):
        tp, fp, fn, tn, p, rc, f1, fnr = metrics(rows, key)
        print(f"  {name:13s} TP={tp:2d} FP={fp} FN={fn} TN={tn}  precision={fmt(p)} recall={fmt(rc)} F1={f1:.2f} FNR={fmt(fnr)}")
    print("\n  -> results\\combined_results.csv")


if __name__ == "__main__":
    main()
