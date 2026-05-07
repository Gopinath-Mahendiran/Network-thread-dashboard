"""
Flask Blueprints — main page and all /api/* routes.
"""
import os
from collections import Counter
from datetime import datetime, timezone

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request,
)
from werkzeug.utils import secure_filename

from app.ids_manager import get_engine
from app.scanner import LiveScanner
from ids.pcap_reader import PcapReader

# ── Blueprints ──────────────────────────────────────────────────────────────
main_bp = Blueprint("main", __name__)
api_bp = Blueprint("api", __name__)

# ── Module-level singletons (created after first request) ───────────────────
_live_scanner: LiveScanner | None = None
_upload_results: dict = {
    "alerts": [],
    "packets": 0,
    "filename": None,
    "processed_at": None,
}


# ── Helpers ─────────────────────────────────────────────────────────────────
def _allowed_file(filename: str) -> bool:
    allowed = current_app.config["ALLOWED_EXTENSIONS"]
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed


def _get_scanner() -> LiveScanner:
    """Return (and lazily initialise) the global LiveScanner."""
    global _live_scanner
    if _live_scanner is None:
        engine = get_engine(current_app.config["SIGNATURES_PATH"])
        _live_scanner = LiveScanner(engine)
    return _live_scanner


def _build_alert_timeline(alerts: list, bucket_seconds: int = 10) -> list:
    """Group alerts into time buckets for charting."""
    if not alerts:
        return []
    buckets: dict[int, int] = {}
    for a in alerts:
        ts = a.get("ts") or 0
        bucket = int(ts // bucket_seconds) * bucket_seconds
        buckets[bucket] = buckets.get(bucket, 0) + 1
    return [{"t": k, "count": v} for k, v in sorted(buckets.items())]


# ── Main page ────────────────────────────────────────────────────────────────
@main_bp.route("/")
def index():
    scanner = _get_scanner()
    return render_template(
        "dashboard.html",
        signatures_path=current_app.config["SIGNATURES_PATH"],
        upload_results=_upload_results,
        live_stats=scanner.status(),
    )


# ── Live scan endpoints ──────────────────────────────────────────────────────
@api_bp.route("/start_live", methods=["POST"])
def api_start_live():
    data = request.get_json(silent=True) or {}
    iface = data.get("interface") or request.args.get("interface") or "en0"
    scanner = _get_scanner()
    scanner.start(iface=iface)
    return jsonify({"running": scanner.running, "interface": scanner.interface})


@api_bp.route("/stop_live", methods=["POST"])
def api_stop_live():
    scanner = _get_scanner()
    scanner.stop()
    return jsonify({"running": scanner.running})


@api_bp.route("/live_status")
def api_live_status():
    scanner = _get_scanner()
    return jsonify(scanner.status())


@api_bp.route("/live_alerts")
def api_live_alerts():
    scanner = _get_scanner()
    return jsonify(alerts=scanner.recent_alerts(200))


# ── Aggregated stats endpoint (for dashboard charts) ─────────────────────────
@api_bp.route("/stats")
def api_stats():
    scanner = _get_scanner()
    engine = get_engine(current_app.config["SIGNATURES_PATH"])

    live_alerts = scanner.recent_alerts(1000)
    file_alerts = _upload_results.get("alerts", [])
    all_alerts = live_alerts + file_alerts

    proto_counter = Counter(a.get("proto", "OTHER") for a in all_alerts)
    sig_counter = Counter(a.get("sig", "unknown") for a in all_alerts)

    # Top 8 signatures
    top_sigs = [{"label": k, "count": v} for k, v in sig_counter.most_common(8)]

    # Timeline from live alerts only (file alerts have static timestamps)
    timeline = _build_alert_timeline(live_alerts, bucket_seconds=5)

    return jsonify(
        # Scanner
        running=scanner.running,
        interface=scanner.interface or "—",
        live_packets=scanner.packets,
        live_alert_count=len(live_alerts),
        last_error=scanner.last_error,
        last_started=scanner.last_started,
        # File upload
        upload_filename=_upload_results.get("filename"),
        upload_packets=_upload_results.get("packets", 0),
        upload_alert_count=len(file_alerts),
        upload_processed_at=_upload_results.get("processed_at"),
        # Aggregated
        total_packets=scanner.packets + (_upload_results.get("packets") or 0),
        total_alerts=len(all_alerts),
        proto_breakdown=[{"proto": k, "count": v} for k, v in proto_counter.items()],
        top_signatures=top_sigs,
        alert_timeline=timeline,
        # Engine info
        engine_signatures=engine.dfa_state_count,
        server_time=datetime.now(timezone.utc).isoformat(),
    )


# ── File upload endpoint ─────────────────────────────────────────────────────
@api_bp.route("/upload", methods=["POST"])
def api_upload():
    global _upload_results

    if "pcap_file" not in request.files:
        return jsonify({"error": "Missing pcap_file field."}), 400

    file = request.files["pcap_file"]
    if file.filename == "" or not _allowed_file(file.filename):
        return jsonify({"error": "Upload a .pcap or .pcapng file."}), 400

    filename = secure_filename(file.filename)
    destination = os.path.join(current_app.config["UPLOAD_FOLDER"], filename)
    file.save(destination)

    engine = get_engine(current_app.config["SIGNATURES_PATH"])
    scanner = PcapReader(mode="file", pcap_path=destination)
    packets = 0
    alerts = []
    try:
        for pkt in scanner.yield_payloads():
            packets += 1
            _, src, dst, proto, payload = pkt
            for a in engine.scan_payload(payload):
                alerts.append(
                    {
                        "ts": pkt[0],
                        "src": src,
                        "dst": dst,
                        "proto": proto,
                        "sig": a.get("sig"),
                        "offset": a.get("offset"),
                        "match": a.get("match"),
                        "source": "file",
                    }
                )
    except Exception as exc:
        return jsonify({"error": f"Error scanning file: {exc}"}), 500

    _upload_results.update(
        filename=filename,
        packets=packets,
        alerts=alerts,
        processed_at=datetime.utcnow().isoformat() + "Z",
    )
    return jsonify(_upload_results)


@api_bp.route("/upload_results")
def api_upload_results():
    return jsonify(_upload_results)


@api_bp.route("/live_packets")
def api_live_packets():
    scanner = _get_scanner()
    return jsonify(packets=scanner.recent_packets(500))

@api_bp.route("/interfaces")
def api_interfaces():
    from scapy.interfaces import get_if_list
    try:
        ifaces = get_if_list()
    except Exception:
        ifaces = ["en0", "lo0"]
    return jsonify(interfaces=ifaces)


@api_bp.route("/reset", methods=["POST"])
def api_reset():
    """Stop the live scanner and clear all in-memory stats."""
    global _live_scanner, _upload_results
    if _live_scanner is not None:
        _live_scanner.reset()
    _upload_results = {
        "alerts": [],
        "packets": 0,
        "filename": None,
        "processed_at": None,
    }
    return jsonify(ok=True)
