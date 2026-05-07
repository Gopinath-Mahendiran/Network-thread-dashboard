#!/usr/bin/env python3
"""
CLI entrypoint for the DFA-based IDS.
"""
import argparse
import json
import sys
import time
from ids.engine import RegexEngine
from ids.pcap_reader import PcapReader
from ids.utils import log, format_alert

def safe_text(b):
    """Convert bytes/str to a printable string fallback."""
    if b is None:
        return None
    if isinstance(b, (bytes, bytearray)):
        try:
            return b.decode("utf8", errors="replace")
        except Exception:
            return repr(b)
    return str(b)

def load_signatures(path):
    sigs = []
    with open(path, "r", encoding="utf8") as f:
        for idx, line in enumerate(f, start=1):
            # Take the part before the first #
            line_no_comment = line.split('#', 1)[0]
            line = line_no_comment.strip()
            
            if not line:
                continue

            # Allow "label::regex" or just regex
            if "::" in line:
                label, regex = line.split("::", 1)
                label = label.strip()
                regex = regex.strip()
            else:
                label = f"sig_{idx}"
                regex = line
            
            if label and regex:
                sigs.append((label, regex))
    return sigs

def main():
    parser = argparse.ArgumentParser(prog="ids", description="CLI DFA-based IDS")
    parser.add_argument("--signatures", "-s", required=True, help="Signatures file (one regex per line).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pcap", "-p", help="Offline pcap to scan.")
    group.add_argument("--live", "-l", action="store_true", help="Live capture from default interface (requires root).")
    parser.add_argument("--interface", "-i", help="Live capture interface (e.g., lo0).")
    parser.add_argument("--json", action="store_true", help="Output alerts as JSON lines")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")
    parser.add_argument("--max-packets", type=int, default=0, help="Stop after N packets (0=infinite). Useful for tests.")
    args = parser.parse_args()

    if args.verbose:
        log("Verbose mode ON")

    sigs = load_signatures(args.signatures)
    if not sigs:
        log("No signatures loaded. Exiting.")
        sys.exit(1)

    log(f"Loaded {len(sigs)} signatures. Building engine...")
    engine = RegexEngine()
    for label, regex in sigs:
        engine.add_signature(label, regex)
    engine.build()  # build combined DFA
    log("Engine ready. DFA states: %d" % engine.dfa_state_count)

    reader = PcapReader(mode="live" if args.live else "file", pcap_path=args.pcap, iface=args.interface)
    count = 0
    try:
        for pkt in reader.yield_payloads():
            ts, src, dst, proto, payload = pkt
            count += 1
            if args.max_packets and count > args.max_packets:
                break

            alerts = engine.scan_payload(payload)
            if alerts:
                for a in alerts:
                    # compute safe match text if engine did not provide it
                    match_text = a.get("match")
                    if match_text is None and isinstance(payload, (bytes, bytearray)):
                        off = a.get("offset", 0) or 0
                        match_bytes = payload[off:off+64]  # show up to 64 bytes after offset
                        match_text = safe_text(match_bytes)
                    else:
                        match_text = safe_text(match_text)

                    out = {
                        "ts": ts,
                        "src": src,
                        "dst": dst,
                        "proto": proto,
                        "sig": a.get("sig"),
                        "offset": a.get("offset"),
                        "match_text": match_text
                    }
                    if args.json:
                        print(json.dumps(out))
                    else:
                        print(f"Malicious: {format_alert(out)}")
            else:
                if not args.json:
                    print(f"Non-malicious: ts={ts} src={src} dst={dst} proto={proto}")
    except KeyboardInterrupt:
        log("Interrupted by user.")
    finally:
        reader.close()
        log("Done.")

if __name__ == "__main__":
    main()