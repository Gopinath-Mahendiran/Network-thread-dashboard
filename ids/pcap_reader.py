"""
PCAP reader using scapy for offline or live capture.
Yields tuples: (timestamp, src, dst, proto, payload_bytes)
"""
from scapy.all import rdpcap, sniff, Raw, IP, TCP, UDP, Loopback
import time


class PcapReader:
    def __init__(self, mode="file", pcap_path=None, iface=None, stop_event=None):
        self.mode = mode
        self.pcap_path = pcap_path
        self.iface = iface
        self._stop = False
        # Optional threading.Event so live sniff can be stopped cleanly
        self._stop_event = stop_event

    def _process_packet(self, pkt):
        payload = b""
        proto = "OTHER"
        src = None
        dst = None
        ts = getattr(pkt, "time", time.time())

        if pkt.haslayer(Loopback):
            pkt = pkt.payload

        if IP in pkt:
            ip = pkt[IP]
            src = ip.src
            dst = ip.dst
            if TCP in pkt:
                proto = "TCP"
                if Raw in pkt:
                    payload = bytes(pkt[Raw].load)
            elif UDP in pkt:
                proto = "UDP"
                if Raw in pkt:
                    payload = bytes(pkt[Raw].load)
        return (ts, src, dst, proto, payload)

    def yield_payloads(self):
        if self.mode == "file":
            pkts = rdpcap(self.pcap_path)
            for pkt in pkts:
                yield self._process_packet(pkt)
        else:
            # Live capture: use prn callback to yield packets into a queue
            # so we can honour stop_event without relying on scapy's internal loop.
            import queue
            import threading

            q = queue.Queue()

            def _pkt_handler(pkt):
                q.put(pkt)

            def _stop_filter(pkt):
                if self._stop_event and self._stop_event.is_set():
                    return True
                return self._stop

            # Run sniff in its own thread so we can drain the queue here
            t = threading.Thread(
                target=sniff,
                kwargs=dict(
                    iface=self.iface,
                    prn=_pkt_handler,
                    stop_filter=_stop_filter,
                    store=0,
                ),
                daemon=True,
            )
            t.start()

            while not self._stop and not (
                self._stop_event and self._stop_event.is_set()
            ):
                try:
                    pkt = q.get(timeout=0.5)
                    yield self._process_packet(pkt)
                except queue.Empty:
                    continue

    def close(self):
        self._stop = True
