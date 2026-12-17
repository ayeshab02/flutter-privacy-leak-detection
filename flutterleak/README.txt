FlutterLeak - the thesis tool in one command
=============================================

Give it a Flutter APK; it reads the code (static half), runs the app on the phone with Frida inside
(dynamic half), and combines the two with the rule from the thesis (Section 4.3.1) into one verdict.

Run in PowerShell, from this folder:

    py flutterleak.py "..\Experiment2_Benchmark\apks_clean\B02_b02_channel_java.apk"

Options:  --serial <adb-serial>   --wait 15   --static-only   --keep-installed   --out <folder>

Before a run with the phone:
  * phone connected with USB debugging; adb works in PowerShell
  * location on (or a fake location app running); open Google Maps once so the phone reports a location
  * Play Protect scanning and "Verify apps over USB" off; tap "Install" if the phone asks (Xiaomi)
  * the first run installs what Ubuntu needs (lief, androguard, uber-apk-signer) and may take a few minutes;
    an app with a Dart version Blutter has not seen before makes Blutter compile once (5 to 20 minutes)

Verdicts:
  LEAK             the phone's location was seen leaving the app (network or log)
  LEAK SUSPECTED   the static half found a candidate flow that the run neither confirmed nor refuted
  NO LEAK FOUND    no candidate, or the run refuted the candidate (code ran, network used, no location sent)

Each run writes a folder in flutterleak_results\ with report.txt, report.json, the static result and the raw
run files. events.jsonl and logcat.txt contain the phone's location: keep them private.

Files:
  flutterleak.py   the one command (runs on Windows; calls Ubuntu for the static and instrument steps)
  wsl_steps.sh     the Ubuntu steps: setup, static (Blutter + static_flutter.py), patch (patch_apks.py)
It reuses, unchanged, the scripts that produced the thesis results: GlassWing\static_flutter.py,
Dynamic_Frida\patch_apks.py and Experiment3_RealWorld\run_realworld.py. The Frida 17.31.0 gadget and the
hook bundle are taken from the instrumented R08 APK of Experiment 3, so they are the same files.
