import http.client, random, ssl, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = Path(__file__).resolve().parent  # folder with latest.csv
LATEST_CSV = BASE / "latest.csv" / "latest.csv"
if not LATEST_CSV.exists():
    LATEST_CSV = BASE / "latest.csv"

OUT_TXT = BASE / "confirmed_flutter_500.txt"
import os
API_KEY = os.environ.get("ANDROZOO_API_KEY", "")  # set your own AndroZoo key: https://androzoo.uni.lu/access

TARGET_COUNT = 501          # stops immediately once > 500 confirmed Flutter apps are found
BATCH_SIZE = 100            # candidates checked per batch
WORKERS = 20                # AndroZoo official max recommended concurrency
MIN_APK_BYTES = 15_000_000  # skips stripped split-base APKs missing libflutter.so
MAX_APK_BYTES = 85_000_000  # skips bloated Unity/Unreal games
MAX_DEX_BYTES = 8_000_000   # Flutter UI lives in libapp.so, keeping classes.dex relatively compact


def load_existing(txt_path):
    seen_pkgs, seen_shas = set(), set()
    if txt_path.exists():
        for line in txt_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 2 and len(parts[1]) == 64:
                seen_pkgs.add(parts[0])
                seen_shas.add(parts[1].upper())
    return seen_pkgs, seen_shas


def fast_collect_candidates(csv_path, exclude_pkgs):
    t0 = time.time()
    print(f"[1/2] Fast-scanning {csv_path} for Play Store Flutter-sized APKs...")
    latest_per_pkg = {}

    with open(csv_path, "r", encoding="utf-8", errors="ignore", buffering=8 * 1024 * 1024) as f:
        header = f.readline().rstrip("\r\n").split(",")
        col = {name: i for i, name in enumerate(header)}
        i_sha = col["sha256"]
        i_size = col["apk_size"]
        i_pkg = col["pkg_name"]
        i_vc = col["vercode"]
        i_dex = col.get("dex_size", -1)
        i_mkt = col["markets"]

        for line in f:
            if "play.google.com" not in line:
                continue
            parts = line.rstrip("\r\n").split(",")
            if len(parts) <= i_mkt:
                continue
            pkg = parts[i_pkg]
            if not pkg or pkg in exclude_pkgs:
                continue
            try:
                size = int(parts[i_size])
                if not (MIN_APK_BYTES <= size <= MAX_APK_BYTES):
                    continue
                if i_dex != -1 and parts[i_dex] and int(parts[i_dex]) > MAX_DEX_BYTES:
                    continue
                vc = int(parts[i_vc])
            except ValueError:
                continue

            prev = latest_per_pkg.get(pkg)
            if prev is None or vc > prev[0]:
                latest_per_pkg[pkg] = (vc, parts[i_sha].upper())

    candidates = [(pkg, sha) for pkg, (_, sha) in latest_per_pkg.items()]
    random.Random(42).shuffle(candidates)
    print(f"[1/2] Ready: {len(candidates):,} unique latest-version candidates found in {time.time() - t0:.1f}s.")
    return candidates


_tls = threading.local()
_ssl_ctx = ssl.create_default_context()


def get_conn():
    conn = getattr(_tls, "conn", None)
    if conn is None:
        conn = http.client.HTTPSConnection("androzoo.uni.lu", timeout=12, context=_ssl_ctx)
        _tls.conn = conn
    return conn


def reset_conn():
    conn = getattr(_tls, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    _tls.conn = None


def probe_remote_flutter(sha256):
    """Inspects the last 256 KB (ZIP Central Directory) over a reused HTTPS socket."""
    path = f"/api/download?apikey={API_KEY}&sha256={sha256}"
    headers = {"Range": "bytes=-262144", "Connection": "keep-alive"}
    for _ in range(2):
        try:
            conn = get_conn()
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            if resp.status == 206:
                data = resp.read()
                return (b"libflutter.so" in data) or (b"flutter_assets/" in data)
            elif resp.status == 200:
                # Server ignored Range; read first 512 KB then reset socket to avoid draining whole APK
                data = resp.read(524288)
                reset_conn()
                return (b"libflutter.so" in data) or (b"flutter_assets/" in data)
            else:
                resp.read()
                return False
        except Exception:
            reset_conn()
    return False


def main():
    seen_pkgs, seen_shas = load_existing(OUT_TXT)
    confirmed_count = len(seen_shas)
    print(f"Starting with {confirmed_count} already-confirmed Flutter apps in {OUT_TXT.name}.")
    if confirmed_count >= TARGET_COUNT:
        print("Already have > 500 confirmed Flutter apps!")
        return

    candidates = fast_collect_candidates(LATEST_CSV, seen_pkgs)
    lock = threading.Lock()
    stop_event = threading.Event()
    t_start = time.time()

    with open(OUT_TXT, "a", encoding="utf-8") as out_f, ThreadPoolExecutor(max_workers=WORKERS) as pool:
        if confirmed_count == 0:
            out_f.write("pkg_name | sha256 | download_url\n")
            out_f.flush()

        total_batches = (len(candidates) + BATCH_SIZE - 1) // BATCH_SIZE
        for b_idx in range(0, len(candidates), BATCH_SIZE):
            if stop_event.is_set():
                break
            batch = candidates[b_idx : b_idx + BATCH_SIZE]
            batch_num = (b_idx // BATCH_SIZE) + 1

            def check_item(item):
                nonlocal confirmed_count
                if stop_event.is_set():
                    return
                pkg, sha = item
                if probe_remote_flutter(sha):
                    with lock:
                        if stop_event.is_set() or sha in seen_shas:
                            return
                        seen_shas.add(sha)
                        confirmed_count += 1
                        url = f"https://androzoo.uni.lu/api/download?apikey={API_KEY}&sha256={sha}"
                        out_f.write(f"{pkg} | {sha} | {url}\n")
                        out_f.flush()
                        print(f"  [Batch {batch_num}] Confirmed #{confirmed_count}: {pkg} | {sha}")
                        if confirmed_count >= TARGET_COUNT:
                            stop_event.set()

            list(pool.map(check_item, batch))
            elapsed = time.time() - t_start
            rate = min(b_idx + BATCH_SIZE, len(candidates)) / max(elapsed, 0.1)
            print(f"[Batch {batch_num}/{total_batches}] {rate:.1f} apps/sec | Confirmed Flutter: {confirmed_count}/{TARGET_COUNT}")

    print(f"\nDone in {time.time() - t_start:.1f}s! {confirmed_count} confirmed Flutter apps saved to:\n  {OUT_TXT}")


if __name__ == "__main__":
    main()