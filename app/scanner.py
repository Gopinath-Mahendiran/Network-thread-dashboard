"""
LiveScanner — manages a background thread that sniffs live packets.
Buffers ALL packets for display plus flagged alerts separately.
"""
import threading
from collections import deque
from datetime import datetime

from ids.pcap_reader import PcapReader

# Keep at most this many recent packets in memory
MAX_PACKETS = 500
MAX_ALERTS = 1000


class LiveScanner:
    """Manages a live packet-sniffing background thread."""

    def __init__(self, engine):
        self.engine = engine
        self.thread = None
        self.stop_event = threading.Event()
        self.running = False
        self.interface = None
        # All captured packets (rolling buffer)
        self.packet_log: deque = deque(maxlen=MAX_PACKETS)
        # Only packets that triggered a signature
        self.alerts: list = []
        self.packets = 0          # total packets seen
        self.last_error = None
        self.last_started = None

    # ------------------------------------------------------------------ #
    # Public control API
    # ------------------------------------------------------------------ #
    def start(self, iface: str = "en0"):
        if self.running:
            return
        self.stop_event.clear()
        self.packet_log.clear()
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

    def reset(self):
        self.stop()
        self.packet_log.clear()
        self.alerts = []
        self.packets = 0
        self.last_error = None
        self.last_started = None
        self.interface = None

    def status(self) -> dict:
        return {
            "running": self.running,
            "interface": self.interface,
            "packets": self.packets,
            "alerts": len(self.alerts),
            "last_error": self.last_error,
            "last_started": self.last_started,
        }

    def recent_alerts(self, limit: int = 200) -> list:
        return self.alerts[-limit:]

    def recent_packets(self, limit: int = 200) -> list:
        """Return the most recent captured packets (all, not just alerts)."""
        items = list(self.packet_log)
        return items[-limit:]

    # ------------------------------------------------------------------ #
    # Internal background thread
    # ------------------------------------------------------------------ #
    def _run(self):
        try:
            reader = PcapReader(
                mode="live",
                iface=self.interface,
                stop_event=self.stop_event,
            )
            for pkt in reader.yield_payloads():
                if self.stop_event.is_set():
                    break
                self.packets += 1
                ts, src, dst, proto, payload = pkt

                matches = self.engine.scan_payload(payload)
                is_malicious = bool(matches)

                # Log every packet for the live traffic table
                self.packet_log.append(
                    {
                        "ts": ts,
                        "src": src,
                        "dst": dst,
                        "proto": proto,
                        "payload_size": len(payload),
                        "malicious": is_malicious,
                        "sigs": [m.get("sig") for m in matches],
                    }
                )

                # Detailed alert records only for hits
                for a in matches:
                    if len(self.alerts) < MAX_ALERTS:
                        self.alerts.append(
                            {
                                "ts": ts,
                                "src": src,
                                "dst": dst,
                                "proto": proto,
                                "sig": a.get("sig"),
                                "offset": a.get("offset"),
                                "match": a.get("match"),
                                "source": "live",
                            }
                        )

        except Exception as exc:
            self.last_error = str(exc)
        finally:
            self.running = False
