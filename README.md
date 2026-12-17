# Privacy leak detection in Flutter Android apps (static + dynamic)

Code and result tables for the MS thesis *Combining Static and Dynamic Analysis for Privacy Leak Detection in Flutter Android Applications* (Ayesha Bashir, FAST-NUCES, supervised by Dr. Atif Aftab Ahmed Jilani, 2026).

Flutter apps keep their logic in Dart, compiled into `libapp.so`, and reach Android APIs through platform channels. The tool in this repository reads both sides of an app statically (Blutter for the Dart snapshot, androguard for the Java code) and observes the running app with a Frida gadget that hooks the channels, the network and the log. A fixed rule combines the two results.

## Running the tool on one app

`flutterleak/flutterleak.py` runs the whole tool on one APK with one command (Windows PowerShell with adb, plus Ubuntu under WSL for Blutter and patching):

```
py flutterleak\flutterleak.py path\to\app.apk --serial <adb-serial>
```

It runs the static half, builds the Frida-instrumented copy, runs it on the phone, applies the combination rule and prints a verdict (LEAK, LEAK SUSPECTED or NO LEAK FOUND) with the evidence from each half. It calls the same scripts that produced the thesis results. See `flutterleak/README.txt`.

## Repository layout

| Folder | Contents |
|---|---|
| `experiment1_flowdroid/` | Dataset sampling from AndroZoo, FlowDroid 2.13 batch runner (Configurations A and B), per-app results for 501 Flutter apps |
| `experiment2_benchmark/` | Generator for the 14 benchmark apps, phone validation, FlowDroid, dynamic and combined runs, ground truth and results |
| `static_analysis/` | `static_flutter.py` (static component), Blutter batch script, files for running GlassWing without its macOS-only part |
| `dynamic_frida/` | Frida hook scripts and `patch_apks.py`, which adds the Frida gadget to an APK |
| `experiment3_realworld/` | Runner and results for the 10 real apps of Experiment 3 |
| `flutterleak/` | The one-command tool that runs both halves and the combination on one APK |

## Requirements

- Python 3.10+, `pip install -r requirements.txt`
- Java 17 and FlowDroid 2.13 (`soot-infoflow-cmd-jar-with-dependencies.jar`) with Android platform jars
- Blutter (github.com/worawit/blutter, commit 4a60ac6), built on Linux or WSL
- Node.js with `frida-compile` 19.1.0 and `frida-java-bridge` 7.1.0, Frida gadget 17.31.0 (arm64), uber-apk-signer 1.3.0
- Flutter 3.32.8 / Dart 3.8.1 to rebuild the benchmark apps
- An arm64 Android phone with USB debugging (the experiments used Android 15, not rooted)

## Running the experiments

The scripts were written for the original thesis folder, where the folders are named `Datasets`, `Experiment2_Benchmark`, `GlassWing`, `Dynamic_Frida` and `Experiment3_RealWorld`. Paths at the top of each script (and the `THESIS_BASE` variable of `flowdroid_eval.py`) may need adjusting for this layout.

1. **Experiment 1 (FlowDroid on real apps).** Set `ANDROZOO_API_KEY`, run `sample_dataset.py` next to AndroZoo's `latest.csv`, download the APKs, then run `flowdroid_eval.py`. `count_candidates.py` repeats the filtering step and reports how many candidates there were.
2. **Experiment 2 (benchmark).** In `experiment2_benchmark/`: `make_benchmark.py` builds the 14 apps; `server/server.py` receives what they send; `check_benchmark.py --serial <adb-serial>` validates them on the phone; `run_flowdroid_benchmark.py`, `../static_analysis/static_flutter.py`, `run_dynamic.py --serial <adb-serial>` and `combine_results.py` produce the four tool results.
3. **Instrumenting apps.** In `dynamic_frida/`: `npm install`, `npm run build` (or `build-rw` for real apps), then `patch_apks.py`, which needs the Frida 17.31.0 arm64 gadget and uber-apk-signer.
4. **Experiment 3 (real apps).** `experiment3_realworld/run_realworld.py --serial <adb-serial> --wait 20` with a mock location set on the phone.

## Results in short

On the 14-app benchmark (12 planted leaks, 2 negatives), FlowDroid found 0 leaks, the static component 10 (1 false alarm), the dynamic component 10 (no false alarm) and the combined tool 12 (no false alarm). The benchmark is small and was written for the study. On 10 real apps, the dynamic component traced one location leak to an HTTPS request that neither static tool reported. Details are in the thesis and in the `results` folders.

## Data that is not included

APK files (third-party apps, and the 12 to 29 MB benchmark builds), the Frida gadget binary, raw logcat files and event logs. Raw run logs are left out because they can contain the test device's location. The AndroZoo API key is not included; request your own from AndroZoo.

## License

MIT, see `LICENSE`. Blutter, FlowDroid, GlassWing, Frida and androguard keep their own licenses.
