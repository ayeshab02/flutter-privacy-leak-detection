#!/bin/sh
# stand-in for GlassWing's macOS-only coreir_processor: writes one EMPTY CoreIR file, so GlassWing
# continues with its Java-side additions but without any Dart-derived code
out=""
while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done
mkdir -p "$out/out" && : > "$out/out/empty.ir"
echo "stand-in coreir_processor: wrote empty $out/out/empty.ir"
exit 0
