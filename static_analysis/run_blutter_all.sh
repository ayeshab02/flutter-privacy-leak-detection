#!/usr/bin/env bash
# run_blutter_all.sh - runs Blutter on the 14 benchmark apps (static half, Experiment 2).
#
# Run inside Ubuntu (WSL):
#   cd "/mnt/c/Users/HP/Documents/Privacy_Detection_Research Thesis/GlassWing"
#   bash run_blutter_all.sh
#
# What it does:
#   1. downloads Blutter (official version, fixed commit 4a60ac6, Aug 2026) into ~/blutter, once
#   2. for each APK in Experiment2_Benchmark/apks_clean: unzips lib/arm64-v8a (libapp.so + libflutter.so)
#   3. runs Blutter; the FIRST app also downloads the Dart 3.8.1 source and compiles Blutter (5-20 min)
#   4. keeps the full results in ~/bench_work/<case>_out (Linux side) and saves one archive per app,
#      GlassWing/blutter_results/<case>.tar.gz, in the thesis folder.
#      (Archives, because obfuscated apps produce file names that differ only in upper/lower case,
#       e.g. IOc.dart and iOc.dart, which Windows folders cannot hold side by side.)
THESIS="/mnt/c/Users/HP/Documents/Privacy_Detection_Research Thesis"
APKS="$THESIS/Experiment2_Benchmark/apks_clean"
OUT="$THESIS/GlassWing/blutter_results"
WORK="$HOME/bench_work"
BLUTTER="$HOME/blutter"
BLUTTER_COMMIT="4a60ac6"

if [ ! -f "$BLUTTER/blutter.py" ]; then
  echo "== downloading Blutter"
  git clone https://github.com/worawit/blutter.git "$BLUTTER" || exit 1
  (cd "$BLUTTER" && git -c advice.detachedHead=false checkout "$BLUTTER_COMMIT") || exit 1
fi

mkdir -p "$WORK" "$OUT"
log="$OUT/blutter_runs.csv"
echo "case,status,seconds" > "$log"

for apk in "$APKS"/*.apk; do
  name=$(basename "$apk" .apk)
  case_id=${name%%_*}
  [ -n "$case_id" ] || continue
  echo
  echo "== $case_id  ($name.apk)"
  rm -rf "${WORK:?}/${case_id:?}" "${WORK:?}/${case_id:?}_out"
  mkdir -p "$WORK/$case_id"
  unzip -q -o "$apk" 'lib/arm64-v8a/*' -d "$WORK/$case_id"
  start=$(date +%s)
  if python3 "$BLUTTER/blutter.py" "$WORK/$case_id/lib/arm64-v8a" "$WORK/${case_id}_out"; then
    status=ok
    tar czf "$OUT/$case_id.tar.gz" -C "$WORK" "${case_id}_out"
  else
    status=failed
  fi
  secs=$(( $(date +%s) - start ))
  echo "$case_id,$status,$secs" >> "$log"
  echo "   -> $status in ${secs}s"
done

echo
echo "done. One archive per app in GlassWing/blutter_results, summary in blutter_runs.csv:"
cat "$log"
