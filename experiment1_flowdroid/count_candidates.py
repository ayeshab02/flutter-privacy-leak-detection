"""
count_candidates.py - repeats step 1 of sample_dataset.py (no downloads, no API key needed) and reports:
  N       how many AndroZoo apps passed the filters (the "[1/2] Ready: N candidates" number)
  probed  how far down the shuffled list the sampling script had to go to find the 501 Flutter apps

Usage:  py count_candidates.py <path to latest.csv> <path to confirmed_flutter_500.txt>
It reads the whole latest.csv (several GB), so it takes a few minutes.
"""
import random, sys, time

MIN_APK, MAX_APK, MAX_DEX = 15_000_000, 85_000_000, 8_000_000


def main(csv_path, confirmed_path):
    t0 = time.time()
    latest = {}
    with open(csv_path, "r", encoding="utf-8", errors="ignore", buffering=8 * 1024 * 1024) as f:
        header = f.readline().rstrip("\r\n").split(",")
        col = {n: i for i, n in enumerate(header)}
        i_sha, i_size, i_pkg, i_vc, i_mkt = col["sha256"], col["apk_size"], col["pkg_name"], col["vercode"], col["markets"]
        i_dex = col.get("dex_size", -1)
        for n, line in enumerate(f):
            if n and n % 5_000_000 == 0:
                print(f"  ... {n:,} rows read ({time.time() - t0:.0f} s)")
            if "play.google.com" not in line:
                continue
            p = line.rstrip("\r\n").split(",")
            if len(p) <= i_mkt or not p[i_pkg]:
                continue
            try:
                size = int(p[i_size])
                if not (MIN_APK <= size <= MAX_APK):
                    continue
                if i_dex != -1 and p[i_dex] and int(p[i_dex]) > MAX_DEX:
                    continue
                vc = int(p[i_vc])
            except ValueError:
                continue
            prev = latest.get(p[i_pkg])
            if prev is None or vc > prev[0]:
                latest[p[i_pkg]] = (vc, p[i_sha].upper())

    cand = [(pkg, sha) for pkg, (_, sha) in latest.items()]
    random.Random(42).shuffle(cand)          # same seed and order as sample_dataset.py
    pos = {sha: i for i, (_, sha) in enumerate(cand)}

    confirmed = []
    for ln in open(confirmed_path, encoding="utf-8", errors="ignore"):
        parts = [x.strip() for x in ln.split("|")]
        if len(parts) >= 2 and len(parts[1]) == 64:
            confirmed.append(parts[1].upper())
    found = [pos[s] for s in confirmed if s in pos]

    print()
    print(f"N (candidates after filtering):      {len(cand):,}")
    print(f"Confirmed Flutter apps in the file:  {len(confirmed)}  (found in the shuffled list: {len(found)})")
    if found:
        last = max(found)
        batches = last // 100 + 1
        print(f"Last confirmed app was candidate no. {last + 1:,} in the shuffled list")
        print(f"Candidates probed: about {batches * 100:,} ({batches} batches of 100)")
    print(f"Time: {time.time() - t0:.0f} s")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
