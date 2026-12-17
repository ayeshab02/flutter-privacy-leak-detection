#!/usr/bin/env bash
# wsl_steps.sh - the Linux (Ubuntu/WSL) steps of FlutterLeak. Called by flutterleak.py; you do not run it by hand.
#
#   setup  <reference instrumented APK>                 installs what the Linux steps need (once)
#   static <apk> <out dir> <static_flutter.py>          Blutter + static half for one APK
#   patch  <apk> <out dir> <patch_apks.py>              builds the Frida-instrumented copy of one APK
set -e
cmd="$1"; shift
TOOLS="$HOME/fl_tools"; BLUTTER="$HOME/blutter"; WORK="$HOME/fl_work"

case "$cmd" in
setup)
  ref="$1"
  mkdir -p "$TOOLS"
  python3 -c "import lief" 2>/dev/null || pip3 install --break-system-packages -q lief
  python3 -c "import androguard" 2>/dev/null || pip3 install --break-system-packages -q androguard==4.1.4
  if [ ! -f "$TOOLS/uber-apk-signer.jar" ]; then
    echo "  downloading uber-apk-signer 1.3.0"
    wget -q -O "$TOOLS/uber-apk-signer.jar" \
      https://github.com/patrickfav/uber-apk-signer/releases/download/v1.3.0/uber-apk-signer-1.3.0.jar
  fi
  if [ ! -f "$BLUTTER/blutter.py" ]; then
    echo "  downloading Blutter (commit 4a60ac6)"
    git clone -q https://github.com/worawit/blutter.git "$BLUTTER"
    (cd "$BLUTTER" && git -c advice.detachedHead=false checkout -q 4a60ac6)
  fi
  # The Frida 17.31.0 gadget and the real-app hook bundle are taken from an APK that was already
  # instrumented for Experiment 3 (R08), so the tool uses exactly the files that produced the thesis results.
  if [ ! -f "$TOOLS/libfrida-gadget.so" ] || [ ! -f "$TOOLS/hooks_rw_bundle.js" ]; then
    if [ -z "$ref" ] || [ ! -f "$ref" ]; then
      echo "  Frida files missing. Put the Frida 17.31.0 Android arm64 gadget at $TOOLS/libfrida-gadget.so"
      echo "  and the bundled real-app hooks (dynamic_frida: npm install; npm run build-rw) at $TOOLS/hooks_rw_bundle.js"
      exit 1
    fi
    rm -rf "$TOOLS/ref"; mkdir -p "$TOOLS/ref"
    unzip -q -o "$ref" 'lib/arm64-v8a/libfrida-gadget.so' 'lib/arm64-v8a/libfrida-gadget.script.so' -d "$TOOLS/ref"
    cp "$TOOLS/ref/lib/arm64-v8a/libfrida-gadget.so" "$TOOLS/libfrida-gadget.so"
    cp "$TOOLS/ref/lib/arm64-v8a/libfrida-gadget.script.so" "$TOOLS/hooks_rw_bundle.js"
    rm -rf "$TOOLS/ref"
  fi
  java -version >/dev/null 2>&1 || { echo "  Java is missing: sudo apt install -y openjdk-17-jre-headless"; exit 1; }
  echo "  setup ok"
  ;;
static)
  apk="$1"; out="$2"; static_py="$3"
  rm -rf "$WORK/static"; mkdir -p "$WORK/static/apks" "$out"
  cp "$apk" "$WORK/static/apks/APP_input.apk"
  python3 -c "
from loguru import logger; logger.remove()
from androguard.core.apk import APK
print(APK('$WORK/static/apks/APP_input.apk').get_package())" > "$out/package.txt"
  if unzip -q -o "$WORK/static/apks/APP_input.apk" 'lib/arm64-v8a/*' -d "$WORK/static/APP" 2>/dev/null \
     && [ -f "$WORK/static/APP/lib/arm64-v8a/libapp.so" ]; then
    echo "  Blutter: reading libapp.so (the first app of a new Dart version compiles Blutter, 5 to 20 min)"
    if python3 "$BLUTTER/blutter.py" "$WORK/static/APP/lib/arm64-v8a" "$WORK/static/APP_out" > "$out/blutter_log.txt" 2>&1; then
      echo "  Blutter: ok"
    else
      echo "  Blutter: could not read this app (see blutter_log.txt); Java side only"
    fi
  else
    echo "  no arm64 libapp.so in this APK: Java side only"
  fi
  python3 "$static_py" --apks "$WORK/static/apks" --blutter "$WORK/static" --out "$out/static_result.csv" > "$out/static_log.txt" 2>&1
  echo "  static half: done"
  ;;
patch)
  apk="$1"; out="$2"; patch_py="$3"
  rm -rf "$WORK/patch"; mkdir -p "$WORK/patch/in" "$WORK/patch/out" "$out"
  cp "$apk" "$WORK/patch/in/APP_input.apk"
  python3 "$patch_py" --apks "$WORK/patch/in" --out "$WORK/patch/out" --gadget "$TOOLS/libfrida-gadget.so" \
          --hooks "$TOOLS/hooks_rw_bundle.js" --signer "$TOOLS/uber-apk-signer.jar" > "$out/patch_log.txt" 2>&1
  signed=$(ls "$WORK"/patch/out/*.apk | head -1)
  cp "$signed" "$out/APP_instrumented.apk"
  echo "  instrumented APK: done"
  ;;
*)
  echo "unknown step: $cmd"; exit 2 ;;
esac
