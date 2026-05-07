#!/usr/bin/env python3
import os
import tempfile
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from ids.cli import load_signatures
from ids.engine import RegexEngine
from ids.pcap_reader import PcapReader

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SIGNATURES_PATH = os.path.join(BASE_DIR, "samples", "signatures.txt")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXTENSIONS = {"pcap", "pcapng"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change-this-secret")


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def build_engine():
    engine = RegexEngine()
    signatures = load_signatures(SIGNATURES_PATH)
    for label, regex in signatures:
        engine.add_signature(label, regex)
    engine.build()
    return engine


class LiveScanner:
    def __init__(self, engine):
        self.engine = engine
        self.thread = None
        self.stop_event = threading.Event()
        self.running = False
        self.interface = None
        self.packets_list = []  # all packets
        self.alerts = []  # malicious packets
        self.packets = 0
        self.last_error = None
        self.last_started = None

    def start(self, iface="lo0"):
        if self.running:
            return
        self.stop_event.clear()
        self.packets_list = []
        self.alerts = []
        self.packets = 0
        self.last_error = None
        self.interface = iface
        self.last_started = datetime.utcnow().isoformat() + "Z"
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.running = True
        self.thread.start()

    def stop(self):
        if not self.running:
            return
        self.stop_event.set()
        self.running = False

    def _run(self):
        try:
            reader = PcapReader(mode="live", iface=self.interface)
            for pkt in reader.yield_payloads():
                if self.stop_event.is_set():
                    break
                self.packets += 1
                ts, src, dst, proto, payload = pkt
                alerts = self.engine.scan_payload(payload)
                is_malicious = len(alerts) > 0
                
                # add to packets list
                pkt_record = {
                    "ts": ts,
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "malicious": is_malicious,
                    "sigs": [a.get("sig") for a in alerts],
                    "payload_size": len(payload) if payload else 0,
                    "source": "live",
                }
                self.packets_list.append(pkt_record)
                
                # add malicious alerts
                if alerts:
                    for a in alerts:
                        self.alerts.append({
                            "ts": ts,
                            "src": src,
                            "dst": dst,
                            "proto": proto,
                            "sig": a.get("sig"),
                            "offset": a.get("offset"),
                            "match": a.get("match"),
                            "source": "live",
                        })
                
                # keep only last 1000 packets
                if len(self.packets_list) > 1000:
                    self.packets_list = self.packets_list[-1000:]
                
                if self.stop_event.is_set():
                    break
        except Exception as exc:
            self.last_error = str(exc)
        finally:
            self.running = False


engine = build_engine()
live_scanner = LiveScanner(engine)
upload_results = {"alerts": [], "packets": 0, "filename": None, "processed_at": None}


@app.route("/")
def index():
    return render_template(
        "dashboard.html",
        signatures_path=SIGNATURES_PATH,
        upload_results=upload_results,
        live_stats={
            "running": live_scanner.running,
            "interface": live_scanner.interface,
            "packets": live_scanner.packets,
            "alerts": len(live_scanner.alerts),
            "last_error": live_scanner.last_error,
            "last_started": live_scanner.last_started,
        },
    )


@app.route("/api/start_live", methods=["POST"])
def api_start_live():
    data = request.get_json(silent=True) or {}
    iface = data.get("interface") or request.args.get("interface") or "lo0"
    live_scanner.start(iface=iface)
    return jsonify({"running": live_scanner.running, "interface": live_scanner.interface})


@app.route("/api/stats")
def api_stats():
    """Return comprehensive dashboard statistics."""
    from ids.cli import load_signatures
    sigs = load_signatures(SIGNATURES_PATH)
    
    # Calculate protocol breakdown from packets
    proto_count = {}
    for pkt in live_scanner.packets_list:
        proto = pkt.get("proto", "OTHER")
        proto_count[proto] = proto_count.get(proto, 0) + 1
    
    proto_breakdown = [{"proto": p, "count": c} for p, c in proto_count.items()]
    
    # Alert timeline (group by minute)
    alert_timeline = []
    alert_times = {}
    for alert in live_scanner.alerts:
        ts = alert.get("ts", 0)
        minute = int(ts / 60) * 60
        alert_times[minute] = alert_times.get(minute, 0) + 1
    for t in sorted(alert_times.keys())[-10:]:
        alert_timeline.append({"t": t, "count": alert_times[t]})
    
    return jsonify(
        running=live_scanner.running,
        interface=live_scanner.interface,
        total_packets=live_scanner.packets,
        total_alerts=len(live_scanner.alerts),
        engine_signatures=len(sigs),
        live_packets=live_scanner.packets,
        live_alert_count=len(live_scanner.alerts),
        upload_filename=upload_results.get("filename"),
        upload_packets=upload_results.get("packets", 0),
        upload_alert_count=len(upload_results.get("alerts", [])),
        upload_processed_at=upload_results.get("processed_at"),
        last_error=live_scanner.last_error,
        last_started=live_scanner.last_started,
        server_time=datetime.utcnow().isoformat() + "Z",
        alert_timeline=alert_timeline,
        proto_breakdown=proto_breakdown,
    )


@app.route("/api/stop_live", methods=["POST"])
def api_stop_live():
    live_scanner.stop()
    return jsonify({"running": live_scanner.running})


@app.route("/api/live_status")
def api_live_status():
    return jsonify(
        running=live_scanner.running,
        interface=live_scanner.interface,
        packets=live_scanner.packets,
        alerts=len(live_scanner.alerts),
        last_error=live_scanner.last_error,
        last_started=live_scanner.last_started,
    )


@app.route("/api/live_packets")
def api_live_packets():
    return jsonify(packets=live_scanner.packets_list[-500:])


@app.route("/api/live_alerts")
def api_live_alerts():
    return jsonify(alerts=live_scanner.alerts[-200:])


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if "pcap_file" not in request.files:
        return jsonify({"error": "Missing pcap_file field."}), 400
    file = request.files["pcap_file"]
    if file.filename == "" or not allowed_file(file.filename):
        return jsonify({"error": "Upload a .pcap or .pcapng file."}), 400

    filename = secure_filename(file.filename)
    destination = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(destination)

    scanner = PcapReader(mode="file", pcap_path=destination)
    packets = 0
    alerts = []
    try:
        for pkt in scanner.yield_payloads():
            packets += 1
            _, src, dst, proto, payload = pkt
            matches = engine.scan_payload(payload)
            for a in matches:
                alerts.append({
                    "ts": pkt[0],
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "sig": a.get("sig"),
                    "offset": a.get("offset"),
                    "match": a.get("match"),
                    "source": "file",
                })
    except Exception as exc:
        return jsonify({"error": f"Error scanning file: {exc}"}), 500

    upload_results.update(
        filename=filename,
        packets=packets,
        alerts=alerts,
        processed_at=datetime.utcnow().isoformat() + "Z",
    )
    return jsonify(upload_results)


@app.route("/api/upload_results")
def api_upload_results():
    return jsonify(upload_results)


if __name__ == "__main__":
    import os
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
