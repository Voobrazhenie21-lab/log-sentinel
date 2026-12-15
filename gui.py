"""Local Log Sentinel UI. Uses the same analysis pipeline as the CLI."""
import base64
import json
import secrets
import sys
import os
import sqlite3
from contextlib import closing
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from log_sentinel.parsers import parse_log_content
from log_sentinel.engine import DetectionEngine
from log_sentinel.reporter import generate_json_report

ROOT = Path(__file__).resolve().parent
LIMIT = 10 * 1024 * 1024
EXT = {".json", ".csv", ".jsonl", ".txt", ".log"}


def build_page(key=""):
    template = (ROOT / "ui/index.html").read_text(encoding="utf8")
    sample = (ROOT / "samples/sample_report.json").read_text(encoding="utf8")
    data = json.dumps(json.loads(sample), ensure_ascii=False).replace("<", r"\u003c")
    assets = ROOT / "ui"
    for name in ("extra.css", "locale.js", "workspace.js", "pdf.js", "vendor/jspdf.umd.min.js"):
        template = template.replace("/*" + name + "*/", (assets / name).read_text(encoding="utf8"))
    for style in ("Regular", "Bold"):
        font = (assets / "vendor" / f"LiberationSans-{style}.ttf").read_bytes()
        template = template.replace("__" + style + "__", base64.b64encode(font).decode())
    return template.replace("__LOCAL_KEY__", key).replace("__SAMPLE__", data).encode()


def analyze(files: list) -> dict:
    """Decode uploads in request order without constructing any filesystem paths."""
    if not isinstance(files, list) or not 1 <= len(files) <= 40:
        raise ValueError
    total = 0
    events = []
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError
        stem, dot, extension = item["name"].rpartition(".")
        suffix = dot + extension.lower()
        if not stem or suffix not in EXT:
            raise ValueError
        content = base64.b64decode(item["data"], validate=True)
        total += len(content)
        if total > LIMIT:
            raise ValueError
        text = content.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        events.extend(parse_log_content(text, suffix))
    report = generate_json_report(events, DetectionEngine().analyze(events))
    report["timeline"] = [
        {k: getattr(event, k) for k in ("timestamp", "host", "source_type", "event_id", "action", "status")}
        for event in events
    ]
    return report


def storage(action, data, folder=None):
    if folder is None:
        folder = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / ".log-sentinel"
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    with closing(sqlite3.connect(folder / "history.sqlite3")) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, name TEXT, updated INTEGER, count INTEGER, content TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS prefs (id INTEGER PRIMARY KEY, data TEXT)")
        if action == "list":
            return [dict(r) for r in db.execute("SELECT id, name, updated, count FROM cases ORDER BY updated DESC")]
        if action == "prefs":
            if data:
                db.execute("INSERT OR REPLACE INTO prefs VALUES(1,?)", (json.dumps(data),))
            row = db.execute("SELECT data FROM prefs").fetchone()
            return json.loads(row[0]) if row else {}
        if action == "save":
            db.execute("INSERT OR REPLACE INTO cases VALUES(?,?,?,?,?)",
                       (data["id"], data["name"], data["updated"], len(data["report"]["alerts"]),
                        json.dumps(data, ensure_ascii=False)))
        elif action == "read":
            row = db.execute("SELECT content FROM cases WHERE id=?", (data["id"],)).fetchone()
            return json.loads(row[0]) if row else None
        elif action == "delete":
            db.execute("DELETE FROM cases WHERE id=?", (data["id"],))
        else:
            raise ValueError
        return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != self.server.address:
            return self.reply(404, b"{}")
        self.reply(200, self.server.page, "text/html")

    def do_POST(self):
        if (self.path not in ("/analyze", "/list", "/read", "/delete", "/save", "/prefs") or self.headers.get("Host") != self.server.address
                or self.headers.get("Origin") != "http://" + self.server.address
                or self.headers.get("X-Local") != self.server.key):
            return self.reply(403, b"{}")
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= (15 if self.path == "/analyze" else 100) * 1024 * 1024:
                return self.reply(413, b"{}")
            data = json.loads(self.rfile.read(size))
            report = analyze(data) if self.path == "/analyze" else storage(self.path[1:], data)
            result = json.dumps(report).encode()
        except (sqlite3.Error, OSError, ValueError, KeyError, AttributeError, TypeError, IndexError, OverflowError, RecursionError):
            return self.reply(400, b"{}")
        self.reply(200, result)


def main():
    if "--export" in sys.argv:
        (ROOT / "Log-Sentinel.html").write_bytes(build_page())
        return
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.address = "127.0.0.1:" + str(server.server_port)
        server.key = secrets.token_hex(24)
        server.page = build_page(server.key)
        url = "http://" + server.address + "/"
        if "--no-browser" not in sys.argv:
            print("Log Sentinel 2.0.1 | Ctrl+C to exit", flush=True)
        print(url, flush=True)
        if "--no-browser" not in sys.argv:
            try:
                webbrowser.open(url)
            except (OSError, webbrowser.Error):
                print("Open the link above in a browser.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
