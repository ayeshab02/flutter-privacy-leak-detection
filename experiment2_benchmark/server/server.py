#!/usr/bin/env python3
"""
server.py - local "attacker" server for the benchmark (Experiment 2).

Run in:  <thesis folder>\\Experiment2_Benchmark\\server
    py server.py

Listens on port 8080. The apps send to http://127.0.0.1:8080, which check_benchmark.py forwards
from the phone or emulator to this laptop with "adb reverse".
Every request is printed and appended to ..\\results\\server_log.jsonl.
A request whose body or URL contains a canary value is flagged as a LEAK. Canaries are read from
..\\results\\canaries.json (written by check_benchmark.py: the emulator's fake location or the phone's
own location); also matched URL-encoded or Base64. Stop with Ctrl+C.
"""
import base64, json, threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlparse

PORT = 8080
DEFAULT_CANARIES = ["37.422", "-122.084"]    # emulator fake location; replaced by results\canaries.json
LOG = Path(__file__).resolve().parent.parent / "results" / "server_log.jsonl"
CANARY_FILE = LOG.parent / "canaries.json"


def canaries():
    try:
        return json.loads(CANARY_FILE.read_text(encoding="utf-8")) or DEFAULT_CANARIES
    except Exception:
        return DEFAULT_CANARIES
lock = threading.Lock()


def find_canaries(text):
    forms = {text, unquote_plus(text)}
    try:
        forms.add(base64.b64decode(text + "=" * (-len(text) % 4), validate=False).decode("utf-8", "ignore"))
    except Exception:
        pass
    return sorted({c for c in canaries() for f in forms if c in f})


class H(BaseHTTPRequestHandler):
    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "ignore") if n else ""
        u = urlparse(self.path)
        q = parse_qs(u.query)
        hits = find_canaries(body + " " + self.path)
        rec = {"time": datetime.now().isoformat(timespec="seconds"), "method": self.command,
               "path": u.path, "case": (q.get("case") or [""])[0], "body": body[:500],
               "user_agent": self.headers.get("User-Agent", ""), "canaries_found": hits, "leak": bool(hits)}
        with lock:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        tag = "LEAK" if hits else "ok  "
        print(f"[{rec['time']}] {tag} case={rec['case']:5s} via={u.path:6s} body={body[:60]!r}")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _handle

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"listening on 0.0.0.0:{PORT}  (apps reach it as http://127.0.0.1:{PORT} via adb reverse)")
    print(f"log file: {LOG}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
