#!/usr/bin/env python3
"""
patch_apks.py - builds the Frida-instrumented copies of the 14 benchmark apps.

For each clean APK:
  1. adds libfrida-gadget.so (Frida 16.7.19, Android arm64) to lib/arm64-v8a
  2. adds libfrida-gadget.config.so (script mode: run hooks.js at load, no laptop connection needed)
     and libfrida-gadget.script.so (= hooks.js); names start with lib and end with .so so Android extracts them
     next to the gadget (the apps use extractNativeLibs=true)
  3. makes libflutter.so depend on libfrida-gadget.so (one DT_NEEDED entry, with LIEF), so the gadget loads
     as soon as Flutter starts, before any Dart code or channel message runs
  4. removes the old signature, rezips with each entry's original compression, then zipaligns and signs with
     uber-apk-signer (debug key)
The clean APKs are never changed; patched copies go to apks_frida/.
"""
import argparse, json, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path
import lief

CONFIG = {"interaction": {"type": "script", "path": "libfrida-gadget.script.so", "on_change": "ignore"}}


def patch(apk, out_dir, gadget, hooks, work):
    case = apk.name.split("_")[0]
    tmp = work / case
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    unsigned = tmp / apk.name
    with zipfile.ZipFile(apk) as zin:
        lf = tmp / "libflutter.so"
        lf.write_bytes(zin.read("lib/arm64-v8a/libflutter.so"))
        elf = lief.parse(str(lf))
        if "libfrida-gadget.so" not in [l for l in elf.libraries]:
            elf.add_library("libfrida-gadget.so")
        elf.write(str(lf))
        with zipfile.ZipFile(unsigned, "w") as zout:
            for info in zin.infolist():
                n = info.filename
                if n.startswith("META-INF/") and n.split("/")[-1].upper().endswith((".SF", ".RSA", ".EC", ".DSA", ".MF")):
                    continue
                data = lf.read_bytes() if n == "lib/arm64-v8a/libflutter.so" else zin.read(n)
                zi = zipfile.ZipInfo(n, date_time=info.date_time)
                zi.compress_type = info.compress_type
                zi.external_attr = info.external_attr
                zout.writestr(zi, data)
            for name, data in (("libfrida-gadget.so", gadget.read_bytes()),
                               ("libfrida-gadget.config.so", json.dumps(CONFIG).encode()),
                               ("libfrida-gadget.script.so", hooks.read_bytes())):
                zi = zipfile.ZipInfo("lib/arm64-v8a/" + name, date_time=(2026, 12, 6, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                zout.writestr(zi, data)
    return case, unsigned


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apks", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--gadget", required=True)
    ap.add_argument("--hooks", required=True)
    ap.add_argument("--signer", required=True)
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="patch_"))
    unsigned_dir = work / "unsigned"; unsigned_dir.mkdir()
    for apk in sorted(Path(a.apks).glob("*.apk")):
        case, u = patch(apk, out, Path(a.gadget), Path(a.hooks), work)
        shutil.move(str(u), unsigned_dir / u.name)
        print(f"  {case}: patched")
    r = subprocess.run(["java", "-jar", a.signer, "--apks", str(unsigned_dir), "--out", str(out), "--allowResign"],
                       capture_output=True, text=True)
    print("\n".join(l for l in r.stdout.splitlines() if "VERIFY" in l or "ERROR" in l or "Successfully" in l)[-3000:])
    if r.returncode != 0:
        print(r.stderr[-2000:]); sys.exit(1)
    print("signed APKs in", out)


if __name__ == "__main__":
    main()
