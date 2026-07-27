import os
import sys
import time
import msvcrt
import threading
from typing import List, Dict, Any

# Ensure parent directory is in sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.sniffer import get_interfaces, PacketSniffer

try:
    from rich.console import Console
    from rich.live import Live
    from rich.layout import Layout
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.columns import Columns
    from rich.align import Align
except ImportError:
    print("Error: The 'rich' library is not installed. Please run: pip install rich")
    sys.exit(1)

# Application state
captured_packets: List[Dict[str, Any]] = []
total_bytes = 0
packet_rate = 0
packets_this_second = 0
last_rate_update = time.time()
paused = False
active_filter = "ALL"  # Can be ALL, TCP, UDP, ICMP, ARP, DNS, HTTP, Other

protocol_counts = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "ARP": 0,
    "DNS": 0,
    "HTTP": 0,
    "Other": 0
}

# Color map for protocols
PROTO_COLORS = {
    "TCP": "cyan",
    "UDP": "blue",
    "ICMP": "orange3",
    "ARP": "green",
    "DNS": "purple",
    "HTTP": "magenta",
    "HTTPS": "magenta",
    "IPv4": "white",
    "RAW": "bright_black"
}

def format_bytes(bytes_count: int) -> str:
    if bytes_count == 0:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.2f} TB"

def update_packet_rate():
    global packet_rate, packets_this_second, last_rate_update
    now = time.time()
    elapsed = now - last_rate_update
    if elapsed >= 1.0:
        packet_rate = int(packets_this_second / elapsed)
        packets_this_second = 0
        last_rate_update = now

def packet_callback(packet: Dict[str, Any]):
    global total_bytes, packets_this_second
    if paused:
        return
        
    if 'warning' in packet or 'error' in packet:
        # Ignore diagnostic warnings/errors in main stream table, or print them later
        return

    # Update stats
    total_bytes += packet.get("length", 0)
    packets_this_second += 1

    proto = packet.get("protocol", "Other").upper()
    if proto in ["HTTP", "HTTPS"]:
        protocol_counts["HTTP"] += 1
    elif proto in protocol_counts:
        protocol_counts[proto] += 1
    else:
        protocol_counts["Other"] += 1

    # Insert into captured list
    captured_packets.insert(0, packet)
    if len(captured_packets) > 500:
        captured_packets.pop()

def make_header() -> Panel:
    title = Text("⚡ AG-SNIFF TERMINAL DASHBOARD ⚡", style="bold cyan")
    status_str = "[bold red]PAUSED[/]" if paused else "[bold green]SNIFFING[/]"
    filter_str = f"[bold yellow]FILTER: {active_filter}[/]"
    header_text = Text.assemble(
        title, "  |  ", 
        Text.from_markup(f"Status: {status_str}"), "  |  ",
        Text.from_markup(filter_str)
    )
    return Panel(Align.center(header_text), border_style="cyan")

def make_stats_row() -> Columns:
    # Column 1: Counters
    counter_text = Text.assemble(
        ("Total Packets: ", "bold white"), (f"{len(captured_packets)}\n", "bold green"),
        ("Data Captured: ", "bold white"), (f"{format_bytes(total_bytes)}\n", "bold green"),
        ("Capture Rate:  ", "bold white"), (f"{packet_rate}/s", "bold green")
    )
    counter_panel = Panel(counter_text, title="📊 Stats", border_style="green", expand=True)

    # Column 2: Protocol Breakdown
    proto_lines = []
    for proto, count in protocol_counts.items():
        color = PROTO_COLORS.get(proto, "white")
        proto_lines.append(f"[{color}]{proto:5}[/]: {count}")
    
    # Render side by side or double column
    col1 = "\n".join(proto_lines[:4])
    col2 = "\n".join(proto_lines[4:])
    proto_cols = Columns([Text.from_markup(col1), Text.from_markup(col2)], padding=(0, 4))
    proto_panel = Panel(proto_cols, title="🎯 Protocol Share", border_style="purple", expand=True)

    return Columns([counter_panel, proto_panel], expand=True)

def make_packet_table(height: int) -> Panel:
    table = Table(expand=True, border_style="bright_black")
    table.add_column("Time", width=12, style="dim")
    table.add_column("Proto", width=8, justify="center")
    table.add_column("Source IP", width=18, style="bold")
    table.add_column("Destination IP", width=18, style="bold")
    table.add_column("Len", width=6, justify="right")
    table.add_column("Summary", style="white")

    # Filter packets
    filtered = []
    for p in captured_packets:
        proto = p.get("protocol", "Other").upper()
        if active_filter == "ALL":
            filtered.append(p)
        elif active_filter == "HTTP" and proto in ["HTTP", "HTTPS"]:
            filtered.append(p)
        elif active_filter == proto:
            filtered.append(p)
        elif active_filter == "OTHER" and proto not in ["TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS"]:
            filtered.append(p)

    # Only show what fits on screen (height - offset)
    max_rows = max(1, height - 4)
    for p in filtered[:max_rows]:
        time_str = time.strftime("%H:%M:%S", time.localtime(p.get("timestamp", time.time())))
        proto = p.get("protocol", "RAW")
        color = PROTO_COLORS.get(proto.upper(), "white")
        proto_badge = f"[{color}]{proto}[/]"
        
        table.add_row(
            time_str,
            proto_badge,
            p.get("src_ip", "N/A"),
            p.get("dst_ip", "N/A"),
            str(p.get("length", 0)),
            p.get("summary", "")
        )

    # Fill empty rows to prevent layout flickering
    while len(table.rows) < max_rows:
        table.add_row("", "", "", "", "", "")

    return Panel(table, title="🔌 Live Packet Stream", border_style="blue")

def make_footer() -> Panel:
    controls = Text.from_markup(
        "Controls: [bold yellow][P][/] Pause/Resume  |  "
        "[bold yellow][C][/] Clear Logs  |  "
        "[bold yellow][F][/] Cycle Filters  |  "
        "[bold yellow][Q][/] Quit App"
    )
    return Panel(Align.center(controls), border_style="cyan")

def build_layout(console_height: int) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="stats", size=5),
        Layout(name="body"),
        Layout(name="footer", size=3)
    )
    
    # Calculate body height: header(3) + stats(5) + footer(3) = 11 lines
    body_height = max(5, console_height - 11)
    
    layout["header"].update(make_header())
    layout["stats"].update(make_stats_row())
    layout["body"].update(make_packet_table(body_height))
    layout["footer"].update(make_footer())
    
    return layout

def main():
    console = Console()
    console.clear()
    
    # 1. Adapter selection
    console.print(Panel(Align.center("[bold cyan]AG-SNIFF NETWORK ADAPTER SELECTOR[/]"), border_style="cyan"))
    console.print("[*] Retrieving available network interfaces...")
    interfaces = get_interfaces()
    
    if not interfaces:
        console.print("[red][-] Error: No network interfaces found.[/red]")
        sys.exit(1)
        
    table = Table(title="Available Interfaces", border_style="cyan", expand=True)
    table.add_column("Index", justify="center", style="bold yellow", width=8)
    table.add_column("Description", style="white")
    table.add_column("IP Address", style="green", width=20)
    table.add_column("MAC Address", style="dim", width=20)
    
    for idx, iface in enumerate(interfaces):
        table.add_row(str(idx), iface["description"], iface["ip"], iface["mac"])
        
    console.print(table)
    
    # Select adapter loop
    selected_idx = 0
    while True:
        try:
            choice = input(f"\nSelect adapter index (0-{len(interfaces)-1}, default 8 for Fallback Loopback): ").strip()
            if not choice:
                choice = "8" if len(interfaces) > 8 else "0"
            selected_idx = int(choice)
            if 0 <= selected_idx < len(interfaces):
                break
            console.print(f"[red]Invalid selection. Range is 0 to {len(interfaces)-1}.[/red]")
        except ValueError:
            console.print("[red]Please enter a valid integer index.[/red]")

    selected_iface = interfaces[selected_idx]
    console.print(f"\n[green][+] Selected adapter: {selected_iface['description']} ({selected_iface['ip']})[/green]")
    console.print("[*] Starting packet capture engine...")
    time.sleep(1)

    # 2. Sniffer Startup
    sniffer = PacketSniffer(selected_iface["id"], packet_callback)
    sniffer.start()

    # 3. Main Live Dashboard Loop
    global paused, active_filter, captured_packets, total_bytes
    filters_list = ["ALL", "TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "OTHER"]
    filter_idx = 0

    try:
        # Get terminal size
        width, height = console.size
        
        with Live(build_layout(height), console=console, screen=True, auto_refresh=False) as live:
            while sniffer.running:
                # Update console size and layout
                width, height = console.size
                update_packet_rate()
                live.update(build_layout(height), refresh=True)
                
                # Check for keyboard inputs (non-blocking)
                try:
                    if msvcrt.kbhit():
                        key = msvcrt.getch().decode('utf-8', errors='ignore').lower()
                        if key == 'q':
                            break
                        elif key == 'p':
                            paused = not paused
                        elif key == 'c':
                            captured_packets = []
                            total_bytes = 0
                            for k in protocol_counts:
                                protocol_counts[k] = 0
                        elif key == 'f':
                            filter_idx = (filter_idx + 1) % len(filters_list)
                            active_filter = filters_list[filter_idx]
                except Exception:
                    pass
                        
                time.sleep(0.05)
                
    except KeyboardInterrupt:
        pass
    finally:
        console.clear()
        console.print("[*] Stopping packet sniffer thread...")
        sniffer.stop()
        console.print("[+] Sniffer stopped. Goodbye!")

if __name__ == "__main__":
    main()
