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
import tempfile
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.utils import secure_filename

from capture import CaptureManager
from detector import DetectionEngine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # pcap upload limit

engine = DetectionEngine()
capture = CaptureManager(engine, tshark=os.environ.get("TSHARK"))
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "network_packet_sniffer_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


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
    path = os.path.join(UPLOAD_DIR, name)
    file.save(path)
    capture.stop()
    engine.reset()
    try:
        capture.start_file(path, name)
    except RuntimeError as exc:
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
    args = parser.parse_args()

    if args.demo:
        capture.start_demo()
    elif args.interface:
        capture.start_live(args.interface)
    print(f"Network Packet Sniffer running on http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
