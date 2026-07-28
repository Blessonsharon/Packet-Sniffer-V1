import threading
import time
from typing import Callable, Dict, Any, List
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP, Ether

def get_interfaces() -> List[Dict[str, str]]:
    """Returns a list of available network interfaces."""
    interfaces = []
    try:
        for name, iface in scapy.IFACES.items():
            desc = iface.description if hasattr(iface, 'description') else iface.name
            ip = iface.ip if hasattr(iface, 'ip') else "Unknown"
            mac = iface.mac if hasattr(iface, 'mac') else "Unknown"
            interfaces.append({
                "id": str(name),
                "name": str(iface.name),
                "description": str(desc),
                "ip": str(ip),
                "mac": str(mac)
            })
    except Exception:
        try:
            for iface in scapy.get_if_list():
                interfaces.append({
                    "id": iface,
                    "name": iface,
                    "description": iface,
                    "ip": "Unknown",
                    "mac": "Unknown"
                })
        except Exception:
            interfaces = []
            
    # Always include a loopback/any option
    interfaces.append({
        "id": "any",
        "name": "Loopback / Layer 3 Raw Socket",
        "description": "Fallback L3 Socket (No Npcap required)",
        "ip": "127.0.0.1",
        "mac": "00:00:00:00:00:00"
    })
    
    seen = set()
    unique_interfaces = []
    for iface in interfaces:
        if iface["id"] not in seen:
            seen.add(iface["id"])
            unique_interfaces.append(iface)
            
    return unique_interfaces

class PacketSniffer:
    def __init__(self, interface: str, callback: Callable[[Dict[str, Any]], None]):
        self.interface = interface
        self.callback = callback
        self.running = False
        self.thread = None

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread and threading.current_thread() != self.thread:
            self.thread.join(timeout=1.0)
            self.thread = None

    def _run(self):
        def stop_filter(pkt):
            return not self.running

        # Determine if we should force L3 fallback
        use_l3_fallback = (self.interface == "any")
        
        ifname = self.interface
        if not use_l3_fallback:
            for name, iface in scapy.IFACES.items():
                if name == self.interface or iface.name == self.interface:
                    ifname = iface
                    break

        try:
            if use_l3_fallback:
                scapy.sniff(
                    opened_socket=scapy.conf.L3socket(),
                    prn=self._process_packet,
                    stop_filter=stop_filter,
                    store=0
                )
            else:
                try:
                    scapy.sniff(
                        iface=ifname,
                        prn=self._process_packet,
                        stop_filter=stop_filter,
                        store=0
                    )
                except RuntimeError as re:
                    if "winpcap is not installed" in str(re).lower():
                        self.callback({
                            "warning": "Npcap/WinPcap not detected. Falling back to Layer 3 raw socket."
                        })
                        scapy.sniff(
                            opened_socket=scapy.conf.L3socket(),
                            prn=self._process_packet,
                            stop_filter=stop_filter,
                            store=0
                        )
                    else:
                        raise re
        except Exception as e:
            self.callback({
                "error": f"Error sniffing on interface: {str(e)}"
            })
            self.running = False

    def _process_packet(self, packet):
        try:
            packet_info = {
                "timestamp": time.time(),
                "length": len(packet),
                "protocol": "RAW",
                "src_ip": "N/A",
                "dst_ip": "N/A",
                "src_port": None,
                "dst_port": None,
                "summary": packet.summary(),
                "payload": ""
            }

            if packet.haslayer(Ether):
                packet_info["src_mac"] = packet[Ether].src
                packet_info["dst_mac"] = packet[Ether].dst

            if packet.haslayer(IP):
                packet_info["src_ip"] = packet[IP].src
                packet_info["dst_ip"] = packet[IP].dst
                packet_info["protocol"] = "IPv4"

            if packet.haslayer(ARP):
                packet_info["protocol"] = "ARP"
                packet_info["src_ip"] = packet[ARP].psrc
                packet_info["dst_ip"] = packet[ARP].pdst

            if packet.haslayer(TCP):
                packet_info["protocol"] = "TCP"
                packet_info["src_port"] = packet[TCP].sport
                packet_info["dst_port"] = packet[TCP].dport
                if packet_info["src_port"] == 80 or packet_info["dst_port"] == 80:
                    packet_info["protocol"] = "HTTP"
                elif packet_info["src_port"] == 443 or packet_info["dst_port"] == 443:
                    packet_info["protocol"] = "HTTPS"
            elif packet.haslayer(UDP):
                packet_info["protocol"] = "UDP"
                packet_info["src_port"] = packet[UDP].sport
                packet_info["dst_port"] = packet[UDP].dport
                if packet_info["src_port"] == 53 or packet_info["dst_port"] == 53:
                    packet_info["protocol"] = "DNS"
                    # Extract DNS query name and type
                    if packet.haslayer(scapy.DNS):
                        dns = packet[scapy.DNS]
                        if dns.qr == 0 and dns.qdcount > 0 and dns.qd:  # query
                            try:
                                qname = dns.qd.qname
                                if isinstance(qname, bytes):
                                    qname = qname.decode("utf-8", errors="ignore").rstrip(".")
                                packet_info["dns_query"] = qname
                                packet_info["dns_qtype"] = int(dns.qd.qtype)
                            except Exception:
                                pass
                elif packet_info["src_port"] == 67 or packet_info["dst_port"] == 67 or packet_info["src_port"] == 68 or packet_info["dst_port"] == 68:
                    packet_info["protocol"] = "DHCP"
            elif packet.haslayer(ICMP):
                packet_info["protocol"] = "ICMP"

            if packet.haslayer(scapy.Raw):
                raw_payload = packet[scapy.Raw].load
                packet_info["payload_hex"] = raw_payload.hex()
                ascii_payload = ""
                for char in raw_payload:
                    if 32 <= char <= 126:
                        ascii_payload += chr(char)
                    else:
                        ascii_payload += "."
                packet_info["payload"] = ascii_payload[:500]

            self.callback(packet_info)
        except Exception:
            pass
