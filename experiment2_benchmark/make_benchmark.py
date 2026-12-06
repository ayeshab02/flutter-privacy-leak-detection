#!/usr/bin/env python3
"""
make_benchmark.py - creates and builds the Flutter benchmark apps for Experiment 2.

Run in:  <thesis folder>\\Experiment2_Benchmark
    py make_benchmark.py            create all apps and build all APKs
    py make_benchmark.py --only B03 create/build one case (for testing)
    py make_benchmark.py --no-build create the Flutter projects only

Every app reads the device location in Kotlin (LocationManager.getLastKnownLocation,
a FlowDroid source) and, depending on the case, moves it across a platform channel
and sends it to a sink. Sinks are HttpURLConnection (Java), Log.d (Java) or
package:http (Dart only). All network traffic goes to the local server
(server\\server.py) at http://127.0.0.1:8080; check_benchmark.py forwards that port to the
laptop with "adb reverse", which works on a real phone (over USB) and on the emulator.

Output:  apps\\<case>\\        Flutter projects
         apks\\<case>.apk      release APKs (arm64 + x86_64)
         ground_truth.csv     expected result for every app
Tested for Flutter 3.32.8 / Dart 3.8.1.
"""
import argparse, csv, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
APPS, APKS = HERE / "apps", HERE / "apks"
ORG = "com.thesis.bench"

# ------------------------------------------------------------------ cases
# id, project name, category, leak expected, source -> path -> sink, obfuscated
CASES = [
    ("B01", "b01_java_only",     "Java-only control",          True,  "Kotlin location -> Kotlin HttpURLConnection (Dart only triggers)", False),
    ("B02", "b02_channel_java",  "Channel round trip, Java sink", True, "Kotlin location -> MethodChannel -> Dart -> MethodChannel -> Kotlin HttpURLConnection", False),
    ("B03", "b03_dart_network",  "Dart-only network",          True,  "Kotlin location -> MethodChannel -> Dart -> package:http", False),
    ("B04", "b04_async_stream",  "Asynchronous (EventChannel stream)", True, "Kotlin location -> EventChannel -> Dart Stream.asyncMap + Future.delayed -> package:http", False),
    ("B05", "b05_basic_message", "BasicMessageChannel",        True,  "Kotlin location -> BasicMessageChannel -> Dart -> BasicMessageChannel -> Kotlin Log.d + HttpURLConnection", False),
    ("B06", "b06_lifecycle",     "Lifecycle-dependent",        True,  "Kotlin location -> MethodChannel -> Dart, sent with package:http only after pause/resume", False),
    ("B07", "b07_channel_log",   "Channel round trip, log sink", True, "Kotlin location -> MethodChannel -> Dart -> MethodChannel -> Kotlin Log.d", False),
    ("B08", "b08_hidden_dart",   "Hidden path (user tap), Dart sink", True, "Only after the user taps the screen: Kotlin location -> MethodChannel -> Dart -> package:http", False),
    ("B09", "b09_hidden_java",   "Hidden path (user tap), Java sink", True, "Only after the user taps the screen: Kotlin location -> MethodChannel -> Dart -> MethodChannel -> Kotlin HttpURLConnection", False),
    ("N01", "n01_display_only",  "Negative: display only",     False, "Kotlin location -> MethodChannel -> Dart -> shown on screen, never sent", False),
    ("N02", "n02_constant_send", "Negative: constant sent",    False, "Kotlin reads location but sends only a constant string over HttpURLConnection", False),
    ("B02o", "b02o_channel_java_obf", "Obfuscated build of B02", True, "same as B02, built with --obfuscate", True),
    ("B03o", "b03o_dart_network_obf", "Obfuscated build of B03", True, "same as B03, built with --obfuscate", True),
    ("B04o", "b04o_async_stream_obf", "Obfuscated build of B04", True, "same as B04, built with --obfuscate", True),
]
BASE_OF = {"B02o": "B02", "B03o": "B03", "B04o": "B04"}   # obfuscated cases reuse the base case code
TRIGGER = {"B06": "pause_resume", "B08": "tap", "B09": "tap"}  # all other cases leak by themselves after start

# ------------------------------------------------------------------ Kotlin
KOTLIN = r'''package __PKG__

import android.content.Context
import android.location.LocationManager
import android.util.Log
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.BasicMessageChannel
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StringCodec
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : FlutterActivity() {
    private val benchCase = "__CASE__"

    // SOURCE: LocationManager.getLastKnownLocation + Location.getLatitude/getLongitude
    private fun readLocation(): String {
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        var loc: android.location.Location? = null
        for (p in listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, "fused", LocationManager.PASSIVE_PROVIDER)) {
            if (loc == null) {
                loc = try { lm.getLastKnownLocation(p) } catch (e: Exception) { null }
            }
        }
        return if (loc != null) "" + loc.latitude + "," + loc.longitude else "no-location"
    }

    // SINK: HttpURLConnection.getOutputStream + OutputStream.write
    private fun httpSend(body: String) {
        Thread {
            try {
                val c = URL("http://127.0.0.1:8080/java?case=" + benchCase).openConnection() as HttpURLConnection
                c.requestMethod = "POST"
                c.doOutput = true
                c.outputStream.use { it.write(body.toByteArray()) }
                c.responseCode
                c.disconnect()
            } catch (e: Exception) {
                Log.e("bench", "send failed")
            }
        }.start()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
__HANDLERS__
    }
}
'''

K_GETLOC = '''        MethodChannel(messenger, "bench/main").setMethodCallHandler { call, result ->
            when (call.method) {
                "getLocation" -> result.success(readLocation())
__EXTRA__                else -> result.notImplemented()
            }
        }'''

HANDLERS = {
    "B01": '''        MethodChannel(messenger, "bench/main").setMethodCallHandler { call, result ->
            if (call.method == "go") {
                httpSend(readLocation())
                result.success(true)
            } else {
                result.notImplemented()
            }
        }''',
    "B02": K_GETLOC.replace("__EXTRA__", '''                "upload" -> {
                    httpSend(call.arguments as String)
                    result.success(true)
                }
'''),
    "B03": K_GETLOC.replace("__EXTRA__", ""),
    "B04": '''        EventChannel(messenger, "bench/stream").setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                events?.success(readLocation())
            }
            override fun onCancel(arguments: Any?) {}
        })''',
    "B05": '''        BasicMessageChannel(messenger, "bench/loc", StringCodec.INSTANCE).setMessageHandler { _, reply ->
            reply.reply(readLocation())
        }
        BasicMessageChannel(messenger, "bench/log", StringCodec.INSTANCE).setMessageHandler { message, reply ->
            val m = message ?: ""
            Log.d("bench", m)
            httpSend(m)
            reply.reply("ok")
        }''',
    "B06": K_GETLOC.replace("__EXTRA__", ""),
    "B07": K_GETLOC.replace("__EXTRA__", '''                "log" -> {
                    Log.d("bench", call.arguments as String)
                    result.success(true)
                }
'''),
    "B08": K_GETLOC.replace("__EXTRA__", ""),
    "B09": None,   # filled below (same as B02)
    "N01": K_GETLOC.replace("__EXTRA__", ""),
    "N02": '''        MethodChannel(messenger, "bench/main").setMethodCallHandler { call, result ->
            if (call.method == "go") {
                val ignored = readLocation()
                httpSend("hello-constant")
                result.success(ignored.isNotEmpty())
            } else {
                result.notImplemented()
            }
        }''',
}

HANDLERS["B09"] = HANDLERS["B02"]

# ------------------------------------------------------------------ Dart
DART = r'''import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

const String caseId = '__CASE__';
const String server = 'http://127.0.0.1:8080';
const MethodChannel ch = MethodChannel('bench/main');

void main() => runApp(const BenchApp());

class BenchApp extends StatefulWidget {
  const BenchApp({super.key});

  @override
  State<BenchApp> createState() => _BenchAppState();
}

class _BenchAppState extends State<BenchApp> with WidgetsBindingObserver {
  String status = 'starting';
  bool wasPaused = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    Future<void>.delayed(const Duration(seconds: 2), runCase);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void setStatus(String s) {
    if (mounted) setState(() => status = s);
  }

  Future<void> sendDart(String value) async {
    // SINK (Dart only): package:http, never passes through Android networking APIs
    await http.post(Uri.parse('$server/dart?case=$caseId'), body: value);
  }

  Future<void> runCase() async {
    try {
      await caseBody();
    } catch (e) {
      setStatus('error: $e');
    }
  }

__BODY__

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: onTapScreen,
          child: SizedBox.expand(
            child: Center(child: Text('$caseId\n$status', textAlign: TextAlign.center)),
          ),
        ),
      ),
    );
  }
}
'''

NO_TAP = '''
  Future<void> onTapScreen() async {}'''

NO_LIFECYCLE = '''  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {}''' + NO_TAP

BODIES = {
    "B01": '''  Future<void> caseBody() async {
    await ch.invokeMethod<bool>('go');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B02": '''  Future<void> caseBody() async {
    final String? v = await ch.invokeMethod<String>('getLocation');
    await ch.invokeMethod<bool>('upload', v ?? '');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B03": '''  Future<void> caseBody() async {
    final String? v = await ch.invokeMethod<String>('getLocation');
    await sendDart(v ?? '');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B04": '''  Future<void> caseBody() async {
    const EventChannel ev = EventChannel('bench/stream');
    final String v = await ev
        .receiveBroadcastStream()
        .asyncMap((dynamic e) async {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          return e.toString();
        })
        .first;
    await sendDart(v);
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B05": '''  Future<void> caseBody() async {
    const BasicMessageChannel<String> loc = BasicMessageChannel<String>('bench/loc', StringCodec());
    const BasicMessageChannel<String> log = BasicMessageChannel<String>('bench/log', StringCodec());
    final String? v = await loc.send('get');
    await log.send(v ?? '');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B06": '''  Future<void> caseBody() async {
    setStatus('waiting for pause and resume');
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused) {
      wasPaused = true;
    } else if (state == AppLifecycleState.resumed && wasPaused) {
      wasPaused = false;
      sendAfterResume();
    }
  }

  Future<void> sendAfterResume() async {
    final String? v = await ch.invokeMethod<String>('getLocation');
    await sendDart(v ?? '');
    setStatus('sent after resume');
  }''' + NO_TAP,
    "B07": '''  Future<void> caseBody() async {
    final String? v = await ch.invokeMethod<String>('getLocation');
    await ch.invokeMethod<bool>('log', v ?? '');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
    "B08": '''  Future<void> caseBody() async {
    setStatus('tap the screen');
  }

  Future<void> onTapScreen() async {
    // hidden path: runs only after a user action that an automated run does not perform
    final String? v = await ch.invokeMethod<String>('getLocation');
    await sendDart(v ?? '');
    setStatus('sent after tap');
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {}''',
    "B09": '''  Future<void> caseBody() async {
    setStatus('tap the screen');
  }

  Future<void> onTapScreen() async {
    // hidden path: runs only after a user action that an automated run does not perform
    final String? v = await ch.invokeMethod<String>('getLocation');
    await ch.invokeMethod<bool>('upload', v ?? '');
    setStatus('sent after tap');
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {}''',
    "N01": '''  Future<void> caseBody() async {
    final String? v = await ch.invokeMethod<String>('getLocation');
    setStatus('location (not sent): ${v ?? ''}');
  }
''' + NO_LIFECYCLE,
    "N02": '''  Future<void> caseBody() async {
    await ch.invokeMethod<bool>('go');
    setStatus('done');
  }
''' + NO_LIFECYCLE,
}

PERMS = ('    <uses-permission android:name="android.permission.INTERNET"/>\n'
         '    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>\n'
         '    <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION"/>\n')


def sh(cmd, cwd):
    print(f"  > {cmd}")
    r = subprocess.run(cmd, cwd=cwd, shell=True)
    if r.returncode != 0:
        raise SystemExit(f"command failed ({r.returncode}): {cmd}\nin {cwd}")


def create(cid, name):
    proj = APPS / name
    base = BASE_OF.get(cid, cid)
    if not (proj / "pubspec.yaml").exists():
        APPS.mkdir(parents=True, exist_ok=True)
        sh(f'flutter create --org {ORG} --project-name {name} --platforms android "{proj}"', HERE)
    pkg = f"{ORG}.{name}"
    # Kotlin MainActivity (replace the generated one)
    acts = list((proj / "android" / "app" / "src" / "main").rglob("MainActivity.kt"))
    if not acts:
        raise SystemExit(f"MainActivity.kt not found in {proj}")
    acts[0].write_text(KOTLIN.replace("__PKG__", pkg).replace("__CASE__", cid).replace("__HANDLERS__", HANDLERS[base]),
                       encoding="utf-8")
    # Dart
    (proj / "lib" / "main.dart").write_text(DART.replace("__CASE__", cid).replace("__BODY__", BODIES[base]), encoding="utf-8")
    # Manifest: permissions + cleartext HTTP to the local server
    man = proj / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
    m = man.read_text(encoding="utf-8")
    if "ACCESS_FINE_LOCATION" not in m:
        m = m.replace("<application", PERMS + "    <application", 1)
    if "usesCleartextTraffic" not in m:
        m = m.replace("<application", '<application\n        android:usesCleartextTraffic="true"', 1)
    man.write_text(m, encoding="utf-8")
    # package:http
    if "http:" not in (proj / "pubspec.yaml").read_text(encoding="utf-8"):
        sh("flutter pub add http", proj)
    return proj


def build(cid, name, obf):
    proj = APPS / name
    flags = "--release --target-platform android-arm64,android-x64"
    if obf:
        flags += " --obfuscate --split-debug-info=build/symbols"
    sh(f"flutter build apk {flags}", proj)
    out = proj / "build" / "app" / "outputs" / "flutter-apk" / "app-release.apk"
    APKS.mkdir(exist_ok=True)
    dst = APKS / f"{cid}_{name}.apk"
    shutil.copy2(out, dst)
    print(f"  APK -> {dst}")


def write_ground_truth():
    with open(HERE / "ground_truth.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["case", "package", "apk", "category", "leak_expected", "trigger", "flow", "obfuscated"])
        for cid, name, cat, leak, flow, obf in CASES:
            trig = TRIGGER.get(BASE_OF.get(cid, cid), "start")
            w.writerow([cid, f"{ORG}.{name}", f"{cid}_{name}.apk", cat, "YES" if leak else "NO", trig, flow, obf])
    print("ground_truth.csv written")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="one case id, e.g. B03")
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    todo = [c for c in CASES if not a.only or c[0].lower() == a.only.lower()]
    if not todo:
        raise SystemExit(f"unknown case {a.only}")
    write_ground_truth()
    for cid, name, cat, leak, flow, obf in todo:
        print(f"\n=== {cid}: {cat} ===")
        create(cid, name)
        if not a.no_build:
            build(cid, name, obf)
    print("\nall done. APKs are in", APKS)


if __name__ == "__main__":
    main()
