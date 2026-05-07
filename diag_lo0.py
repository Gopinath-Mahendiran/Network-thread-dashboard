import threading
import time
from scapy.all import sniff, send, rdpcap, IP, ICMP

def sniffer(iface, stop_event):
    print(f"[+] Starting sniffer on interface {iface}...")
    def print_summary(pkt):
        print(f"    -> Sniffed: {pkt.summary()}")
    
    sniff(iface=iface, prn=print_summary, stop_filter=lambda p: stop_event.is_set())
    print("[+] Sniffer stopped.")

def main():
    iface = "lo0"
    pcap_file = "demo_malicious.pcap"
    
    print(f"--- Loopback Diagnostic for interface {iface} ---")
    
    # 1. Start the sniffer in a background thread
    stop_event = threading.Event()
    sniffer_thread = threading.Thread(target=sniffer, args=(iface, stop_event))
    sniffer_thread.start()
    
    time.sleep(2) # Give the sniffer a moment to start up
    
    # 2. Inject the packets
    print(f"\n[+] Injecting packets from {pcap_file}...")
    try:
        pkts = rdpcap(pcap_file)
        send(pkts, loop=0, verbose=0)
        print(f"[+] Sent {len(pkts)} packets.")
    except Exception as e:
        print(f"[!] Error sending packets: {e}")

    time.sleep(2) # Give the sniffer time to process the last packets
    
    # 3. Stop the sniffer
    print("\n[+] Stopping sniffer...")
    stop_event.set()
    # We need to inject one last packet to unblock the sniff function
    send(IP(dst="127.0.0.1")/ICMP(), verbose=0)
    sniffer_thread.join()
    
    print("\n--- Diagnostic Complete ---")
    print("If you saw 'Sniffed:' lines for the injected packets, capture is working.")
    print("If you did not, there is a system or environment issue.")

if __name__ == "__main__":
    main()
