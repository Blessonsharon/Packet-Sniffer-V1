import sys
import os

# Add the current directory to sys.path so we can import sniffer
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from sniffer import get_interfaces, PacketSniffer

def test_callback(packet):
    if 'warning' in packet:
        print(f"\n[WARNING] {packet['warning']}\n")
        return
    if 'error' in packet:
        print(f"\n[ERROR] {packet['error']}\n")
        return
    print(f"[PACKET] Time: {packet['timestamp']:.2f} | Proto: {packet['protocol']} | "
          f"{packet['src_ip']} -> {packet['dst_ip']} | Length: {packet['length']} bytes")
    print(f"  Summary: {packet['summary']}")
    if packet['payload']:
        print(f"  Payload: {packet['payload']}")
    print("-" * 50)

def main():
    print("=== PACKET SNIFFER PHASE 1 VERIFICATION ===")
    
    # 1. Fetch network interfaces
    print("\nRetrieving available network interfaces...")
    interfaces = get_interfaces()
    
    if not interfaces:
        print("[-] Error: No interfaces found!")
        return
        
    print(f"[+] Found {len(interfaces)} interfaces:")
    for idx, iface in enumerate(interfaces):
        print(f"  [{idx}] ID: {iface['id']}")
        print(f"      Name: {iface['name']}")
        print(f"      Desc: {iface['description']}")
        print(f"      IP: {iface['ip']} | MAC: {iface['mac']}")
        print()

    # Find loopback/any or the first interface
    test_iface = "any"  # Default to fallback L3 socket for testing
    for iface in interfaces:
        if iface['id'] == "any":
            test_iface = iface['id']
            break
            
    print(f"[+] Starting packet sniffer test on interface: {test_iface}")
    print("[*] Sniffing first 5 packets (Press Ctrl+C to stop early)...")
    
    captured_count = 0
    
    def packet_tracker(pkt):
        nonlocal captured_count
        test_callback(pkt)
        if 'error' in pkt:
            sniffer.stop()
            return
        if 'warning' in pkt:
            return
        captured_count += 1
        if captured_count >= 5:
            print("[+] Captured 5 packets. Stopping sniffer...")
            sniffer.stop()

    sniffer = PacketSniffer(test_iface, packet_tracker)
    sniffer.start()
    
    # Wait for execution or termination
    try:
        import time
        timeout = 20  # Stop test after 20 seconds if no traffic is captured
        start_time = time.time()
        while sniffer.running and (time.time() - start_time) < timeout:
            time.sleep(0.5)
            
        if sniffer.running:
            print("[-] Timeout: No packets captured in 20 seconds. Stopping...")
            sniffer.stop()
            
    except KeyboardInterrupt:
        print("\n[-] Sniffer stopped manually by user.")
        sniffer.stop()

if __name__ == "__main__":
    main()
