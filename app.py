#!/usr/bin/env python3
"""Network Packet Sniffer - web dashboard for tshark-based network scan detection.

Run:  python app.py            (then open http://127.0.0.1:5000)
Live capture needs Wireshark/tshark (+ Npcap on Windows) and usually admin rights.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import os
import socket
import tempfile
import uuid
from datetime import datetime, timezone

from flask import Flask, Response, abort, jsonify, render_template, request
from werkzeug.utils import secure_filename

from capture import CaptureManager
from detector import DetectionEngine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # pcap upload limit

engine = DetectionEngine()
capture = CaptureManager(engine, tshark=os.environ.get("TSHARK"))
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "network_packet_sniffer_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# ----------------------------------------------------------------- security
# Host names the dashboard may be reached by. Anything else is refused, which
# blocks DNS-rebinding attacks (a malicious website pointing its own domain at
# 127.0.0.1 to read your captured traffic). main() adds LAN addresses when the
# server is bound to a non-loopback address.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
# Every state-changing request must carry this header. Browsers do not let
# another website add custom headers to a cross-site request without a CORS
# preflight, which this server never approves, so this stops CSRF (a page you
# visit silently stopping your capture or uploading a fake pcap).
CSRF_HEADER = ("X-Requested-With", "network-packet-sniffer")


def _hostname(value: str) -> str:
    value = (value or "").strip().lower()
    if value.startswith("["):  # [::1]:5000
        return value[1:value.find("]")]
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


@app.before_request
def enforce_request_security():
    if _hostname(request.host) not in ALLOWED_HOSTS:
        abort(403, description="Host not allowed")
    origin = request.headers.get("Origin")
    if origin and origin != "null" and _hostname(origin.split("://", 1)[-1]) not in ALLOWED_HOSTS:
        abort(403, description="Cross-origin request refused")
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER[0]) != CSRF_HEADER[1]:
        abort(403, description="Missing anti-CSRF header")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def error(message: str, code: int = 400):
    return jsonify({"error": message}), code


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def status():
    return jsonify(capture.status())


@app.get("/api/interfaces")
def interfaces():
    try:
        return jsonify(capture.list_interfaces())
    except Exception as exc:  # tshark missing / no permission
        return error(str(exc), 503)


@app.post("/api/capture/start")
def start_capture():
    body = request.get_json(silent=True) or {}
    mode = body.get("mode", "live")
    capture.stop()  # stop the old source before clearing, so its packets don't leak in
    if body.get("reset", True):
        engine.reset()
    try:
        if mode == "demo":
            capture.start_demo()
        else:
            interface = (body.get("interface") or "").strip()
            if not interface:
                return error("Choose a network interface first.")
            capture.start_live(interface, (body.get("filter") or "").strip())
    except RuntimeError as exc:
        return error(str(exc), 503)
    return jsonify(capture.status())


@app.post("/api/capture/stop")
def stop_capture():
    capture.stop()
    return jsonify(capture.status())


@app.post("/api/upload")
def upload_pcap():
    file = request.files.get("file")
    if not file or not file.filename:
        return error("No file uploaded.")
    name = secure_filename(file.filename)
    if not name.lower().endswith((".pcap", ".pcapng", ".cap")):
        return error("Upload a .pcap, .pcapng or .cap file.")
    # random on-disk name: no collisions, nothing guessable; deleted after analysis
    path = os.path.join(UPLOAD_DIR, f"{uuid.uuid4().hex}{os.path.splitext(name)[1].lower()}")
    file.save(path)
    capture.stop()
    engine.reset()
    try:
        capture.start_file(path, name, delete_after=True)
    except RuntimeError as exc:
        os.remove(path)
        return error(str(exc), 503)
    return jsonify(capture.status())


@app.post("/api/reset")
def reset():
    engine.reset()
    return jsonify({"ok": True})


@app.get("/api/state")
def state():
    packet_since = request.args.get("packet_since", 0, type=int)
    alert_since = request.args.get("alert_since", 0, type=int)
    snap = engine.snapshot(packet_since, alert_since)
    snap["capture"] = capture.status()
    return jsonify(snap)


@app.post("/api/hosts/<ip>/label")
def label_host(ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return error("Not an IP address.")
    label = (request.get_json(silent=True) or {}).get("label", "")
    if label not in ("", "trusted", "flagged"):
        return error("label must be '', 'trusted' or 'flagged'")
    engine.set_label(ip, label)
    return jsonify({"ip": ip, "label": label})


@app.route("/api/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        try:
            return jsonify(engine.update_settings(request.get_json(silent=True) or {}))
        except (ValueError, TypeError) as exc:
            return error(str(exc))
    return jsonify(engine.settings)


@app.get("/api/export/alerts.csv")
def export_alerts():
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["time_utc", "severity", "nmap_flag", "type", "source_ip", "target", "detail", "evidence"])
    for a in engine.all_alerts():
        writer.writerow([
            datetime.fromtimestamp(a["ts"], timezone.utc).isoformat(timespec="seconds"),
            a["severity"], a["flag"], a["label"], a["src"], a["dst"], a["detail"],
            " ".join(map(str, a["evidence"])),
        ])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=network_packet_sniffer_alerts.csv"})


def main() -> None:
    parser = argparse.ArgumentParser(description="Network Packet Sniffer network scan detection dashboard")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1; use 0.0.0.0 only on a trusted network)")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--demo", action="store_true", help="start with simulated traffic")
    parser.add_argument("--interface", "-i", help="start live capture on this interface immediately")
    parser.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                        help="extra host name/IP the dashboard may be opened with (repeatable)")
    args = parser.parse_args()

    ALLOWED_HOSTS.update(h.lower() for h in args.allow_host)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        if args.host not in ("0.0.0.0", "::"):
            ALLOWED_HOSTS.add(args.host.lower())
        try:  # this machine's own LAN addresses and name
            name = socket.gethostname()
            ALLOWED_HOSTS.update({name.lower(), *socket.gethostbyname_ex(name)[2]})
        except OSError:
            pass
        print("WARNING: the dashboard is reachable from your network and has no login. "
              "Only do this on a network you trust.")

    if args.demo:
        capture.start_demo()
    elif args.interface:
        capture.start_live(args.interface)
    print(f"Network Packet Sniffer running on http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
