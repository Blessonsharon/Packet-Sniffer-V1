import os
import sys
import time
import msvcrt
import ipaddress
import threading
from typing import List, Dict, Any, Optional

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.sniffer import get_interfaces, PacketSniffer
from backend.dns_monitor import DnsMonitor
from backend.tls_decryptor import TlsKeyLogWatcher, HttpsSessionLog, launch_browser_with_keylog, DEFAULT_KEYLOG
from backend.router_client import RouterClient, get_default_gateway
from backend.dns_proxy import DnsProxy
from backend.parental import ParentalController, CATEGORY_LABELS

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
    print("Error: The rich library is not installed. Run: pip install rich")
    sys.exit(1)

# == View modes ==
VIEW_MAIN     = "main"      # Devices + Packet Stream (default)
VIEW_DNS      = "dns"       # DNS Activity feed
VIEW_HTTPS    = "https"     # Decrypted HTTPS sessions
VIEW_PROXY    = "proxy"     # DNS Proxy log
VIEW_PARENTAL = "parental"  # Parental control rules
current_view  = VIEW_MAIN

# == Application state ==
captured_packets: List[Dict[str, Any]] = []
total_bytes = 0
packet_rate = 0
packets_this_second = 0
last_rate_update = time.time()
paused = False
active_filter = "ALL"
status_message = ""
status_expiry  = 0.0

protocol_counts = {
    "TCP": 0, "UDP": 0, "ICMP": 0,
    "ARP": 0, "DNS": 0, "HTTP": 0, "Other": 0,
}

# == LAN Device tracker ==
devices: Dict[str, Dict[str, Any]] = {}
devices_lock = threading.Lock()
local_ip:      str = ""
local_network: Optional[ipaddress.IPv4Network] = None

# == Module instances (set in main()) ==
dns_monitor:   Optional[DnsMonitor]       = None
keylog_watcher: Optional[TlsKeyLogWatcher] = None
https_log:      Optional[HttpsSessionLog]  = None
router_client:  Optional[RouterClient]     = None
dns_proxy:      Optional[DnsProxy]         = None
parental_ctrl:  Optional[ParentalController] = None

PROTO_COLORS = {
    "TCP": "cyan", "UDP": "blue", "ICMP": "orange3",
    "ARP": "green", "DNS": "purple", "HTTP": "magenta",
    "HTTPS": "magenta", "DHCP": "yellow", "IPv4": "white",
    "RAW": "bright_black", "Other": "bright_black",
}

def format_bytes(n: int) -> str:
    if n == 0:
        return "0 B"
    v = float(n)
    for u in ["B", "KB", "MB", "GB"]:
        if v < 1024.0:
            return f"{v:.1f} {u}"
        v /= 1024.0
    return f"{v:.1f} TB"

def set_status(msg: str, secs: float = 3.0):
    global status_message, status_expiry
    status_message = msg
    status_expiry  = time.time() + secs

def get_status() -> str:
    if time.time() < status_expiry:
        return status_message
    return ""

def is_same_network(ip_str: str) -> bool:
    if not local_network or not ip_str or ip_str in ("N/A", "0.0.0.0", ""):
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str)
        if addr in (local_network.broadcast_address, local_network.network_address):
            return False
        return addr in local_network
    except ValueError:
        return False

def _update_device(ip: str, pkt_len: int, direction: str, proto: str, mac: str = ""):
    with devices_lock:
        if ip not in devices:
            devices[ip] = {
                "bytes_sent": 0, "bytes_recv": 0,
                "pkts_sent":  0, "pkts_recv":  0,
                "mac": mac or chr(8212), "last_proto": proto,
                "last_seen": time.time(), "hostname": "",
            }
        d = devices[ip]
        if direction == "sent":
            d["bytes_sent"] += pkt_len; d["pkts_sent"] += 1
        else:
            d["bytes_recv"] += pkt_len; d["pkts_recv"] += 1
        if mac:
            d["mac"] = mac
        d["last_proto"] = proto
        d["last_seen"]  = time.time()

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
    if "warning" in packet or "error" in packet:
        return

    pkt_len = packet.get("length", 0)
    total_bytes         += pkt_len
    packets_this_second += 1

    proto = packet.get("protocol", "Other").upper()
    if proto in ("HTTP", "HTTPS"):
        protocol_counts["HTTP"] += 1
    elif proto in protocol_counts:
        protocol_counts[proto] += 1
    else:
        protocol_counts["Other"] += 1

    captured_packets.insert(0, packet)
    if len(captured_packets) > 500:
        captured_packets.pop()

    # DNS monitor
    if dns_monitor:
        dns_monitor.process_packet(packet)

    # LAN device tracking
    src_ip  = packet.get("src_ip",  "N/A")
    dst_ip  = packet.get("dst_ip",  "N/A")
    src_mac = packet.get("src_mac", "")
    dst_mac = packet.get("dst_mac", "")
    dp      = packet.get("protocol", "Other")
    if is_same_network(src_ip):
        _update_device(src_ip, pkt_len, "sent", dp, src_mac)
    if is_same_network(dst_ip):
        _update_device(dst_ip, pkt_len, "recv", dp, dst_mac)

# == UI helpers ==
VIEW_LABELS = {
    VIEW_MAIN:     "Devices + Stream",
    VIEW_DNS:      "DNS Activity",
    VIEW_HTTPS:    "HTTPS Sessions",
    VIEW_PROXY:    "DNS Proxy Log",
    VIEW_PARENTAL: "Parental Rules",
}

def make_header() -> Panel:
    title = Text("AG-SNIFF  NETWORK MONITORING SUITE", style="bold cyan")
    status_str = "[bold red]PAUSED[/]" if paused else "[bold green]SNIFFING[/]"
    view_str   = f"[bold yellow]VIEW: {VIEW_LABELS.get(current_view, current_view)}[/]"
    net_str    = f"[dim]SUBNET: {local_network}[/]" if local_network else "[dim]SUBNET: detecting...[/]"
    header_text = Text.assemble(
        title, "  |  ",
        Text.from_markup(f"Status: {status_str}"), "  |  ",
        Text.from_markup(view_str), "  |  ",
        Text.from_markup(net_str),
    )
    return Panel(Align.center(header_text), border_style="cyan")

def make_stats_row() -> Columns:
    counter_text = Text.assemble(
        ("Packets:  ", "bold white"), (f"{len(captured_packets)}\n", "bold green"),
        ("Data:     ", "bold white"), (f"{format_bytes(total_bytes)}\n", "bold green"),
        ("Rate:     ", "bold white"), (f"{packet_rate}/s", "bold green"),
    )
    counter_panel = Panel(counter_text, title="[green]Stats[/]", border_style="green", expand=True)

    proto_lines = []
    for proto, count in protocol_counts.items():
        color = PROTO_COLORS.get(proto, "white")
        proto_lines.append(f"[{color}]{proto:5}[/]: {count}")
    col1 = "\n".join(proto_lines[:4])
    col2 = "\n".join(proto_lines[4:])
    proto_panel = Panel(
        Columns([Text.from_markup(col1), Text.from_markup(col2)], padding=(0, 2)),
        title="[purple]Protocols[/]", border_style="purple", expand=True,
    )

    with devices_lock:
        dev_count = len(devices)
    dns_q = dns_monitor.total_queries if dns_monitor else 0
    net_text = Text.assemble(
        ("LAN Devices: ", "bold white"), (f"{dev_count}\n", "bold yellow"),
        ("DNS Queries: ", "bold white"), (f"{dns_q}\n", "bold yellow"),
        ("Gateway:     ", "bold white"), (router_client.gateway if router_client else "—", "bold yellow"),
    )
    net_panel = Panel(net_text, title="[yellow]Network[/]", border_style="yellow", expand=True)

    proxy_running = dns_proxy and dns_proxy.running
    proxy_stats   = dns_proxy.get_stats() if dns_proxy else {}
    proxy_text = Text.assemble(
        ("DNS Proxy:  ", "bold white"),
        ("[green]ON[/]\n" if proxy_running else "[red]OFF[/]\n",),
        ("Blocked:    ", "bold white"), (f"{proxy_stats.get('blocked', 0)}\n", "bold red"),
        ("Forwarded:  ", "bold white"), (f"{proxy_stats.get('allowed', 0)}", "bold green"),
    )
    proxy_panel = Panel(proxy_text, title="[red]DNS Proxy[/]", border_style="red", expand=True)

    keys_text = Text.assemble(
        ("1 Main  2 DNS  3 HTTPS\n", "bold white"),
        ("4 Proxy  5 Rules\n", "bold white"),
        ("P Pause  C Clear  F Filter\n", "bold white"),
        ("L Launch Chrome  Q Quit", "bold white"),
    )
    keys_panel = Panel(keys_text, title="[cyan]Keys[/]", border_style="cyan", expand=True)

    return Columns([counter_panel, proto_panel, net_panel, proxy_panel, keys_panel], expand=True)

def make_devices_panel(height: int) -> Panel:
    table = Table(expand=True, border_style="bright_black", show_lines=False, padding=(0, 1))
    table.add_column("IP Address",  width=15, style="bold cyan",    no_wrap=True)
    table.add_column("Hostname",    width=16, style="dim",           no_wrap=True)
    table.add_column("MAC",         width=17, style="dim",           no_wrap=True)
    table.add_column("Proto",       width=6,  justify="center",      no_wrap=True)
    table.add_column("Sent",        width=9,  justify="right", style="green",   no_wrap=True)
    table.add_column("Recv",        width=9,  justify="right", style="magenta", no_wrap=True)
    table.add_column("Pkts",        width=6,  justify="right",       no_wrap=True)
    table.add_column("Seen",        width=6,  justify="right", style="dim",     no_wrap=True)

    max_rows = max(1, height - 4)
    with devices_lock:
        sorted_devs = sorted(
            devices.items(),
            key=lambda kv: kv[1]["bytes_sent"] + kv[1]["bytes_recv"],
            reverse=True,
        )

    added = 0
    for ip, info in sorted_devs:
        if added >= max_rows:
            break
        proto    = info["last_proto"]
        color    = PROTO_COLORS.get(proto.upper(), "white")
        ago      = int(time.time() - info["last_seen"])
        seen_str = f"{ago}s" if ago < 3600 else ">1h"
        is_me    = (ip == local_ip)
        hostname = router_client.get_hostname(ip) if router_client else ip
        label    = ("* " if is_me else "  ") + ip
        table.add_row(
            label, hostname[:15], info["mac"],
            f"[{color}]{proto}[/]",
            format_bytes(info["bytes_sent"]),
            format_bytes(info["bytes_recv"]),
            str(info["pkts_sent"] + info["pkts_recv"]),
            seen_str,
            style="bold" if is_me else "",
        )
        added += 1
    while added < max_rows:
        table.add_row("", "", "", "", "", "", "", "")
        added += 1

    with devices_lock:
        count = len(devices)
    return Panel(table, title=f"[yellow]LAN Devices[/]  [{count} found]  (* = this host)", border_style="yellow")

def make_packet_panel(height: int) -> Panel:
    table = Table(expand=True, border_style="bright_black", padding=(0, 1))
    table.add_column("Time",    width=10, style="dim",    no_wrap=True)
    table.add_column("Proto",   width=7,  justify="center", no_wrap=True)
    table.add_column("Src IP",  width=15, style="bold",   no_wrap=True)
    table.add_column("Dst IP",  width=15, style="bold",   no_wrap=True)
    table.add_column("Len",     width=6,  justify="right", no_wrap=True)
    table.add_column("Summary", style="white")

    filtered = []
    for p in captured_packets:
        proto = p.get("protocol", "Other").upper()
        if active_filter == "ALL":
            filtered.append(p)
        elif active_filter == "HTTP" and proto in ("HTTP", "HTTPS"):
            filtered.append(p)
        elif active_filter == proto:
            filtered.append(p)
        elif active_filter == "OTHER" and proto not in (
                "TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "HTTPS"):
            filtered.append(p)

    max_rows = max(1, height - 4)
    for p in filtered[:max_rows]:
        ts    = time.strftime("%H:%M:%S", time.localtime(p.get("timestamp", time.time())))
        proto = p.get("protocol", "RAW")
        color = PROTO_COLORS.get(proto.upper(), "white")
        table.add_row(
            ts, f"[{color}]{proto}[/]",
            p.get("src_ip", "N/A"), p.get("dst_ip", "N/A"),
            str(p.get("length", 0)), p.get("summary", ""),
        )
    while len(table.rows) < max_rows:
        table.add_row("", "", "", "", "", "")
    return Panel(table, title=f"[blue]Live Packet Stream[/]  [dim]FILTER: {active_filter}[/]", border_style="blue")

def make_dns_panel(height: int) -> Panel:
    table = Table(expand=True, border_style="bright_black", padding=(0, 1))
    table.add_column("Time",       width=10, style="dim",    no_wrap=True)
    table.add_column("Device IP",  width=16, style="bold cyan", no_wrap=True)
    table.add_column("Type",       width=6,  justify="center", style="purple", no_wrap=True)
    table.add_column("Domain Queried", style="bold white")

    max_rows = max(1, height - 6)
    feed = dns_monitor.get_feed(max_rows) if dns_monitor else []
    for entry in feed:
        ts = time.strftime("%H:%M:%S", time.localtime(entry["timestamp"]))
        table.add_row(ts, entry["src_ip"], entry["qtype"], entry["domain"])
    while len(table.rows) < max_rows:
        table.add_row("", "", "", "")

    total = dns_monitor.total_queries if dns_monitor else 0
    return Panel(
        table,
        title=f"[purple]DNS Activity Monitor[/]  [{total} queries captured]",
        border_style="purple",
    )

def make_https_panel(height: int) -> Panel:
    table = Table(expand=True, border_style="bright_black", padding=(0, 1))
    table.add_column("Time",    width=10, style="dim",    no_wrap=True)
    table.add_column("Method",  width=7,  justify="center", style="cyan", no_wrap=True)
    table.add_column("Host",    width=25, style="bold green", no_wrap=True)
    table.add_column("Path",    width=35, style="white",  no_wrap=True)
    table.add_column("Status",  width=7,  justify="center", no_wrap=True)
    table.add_column("Size",    width=8,  justify="right", style="dim", no_wrap=True)

    max_rows = max(1, height - 10)
    sessions = https_log.get_sessions(max_rows) if https_log else []
    for s in sessions:
        ts     = time.strftime("%H:%M:%S", time.localtime(s["timestamp"]))
        status = s.get("status", 0)
        sc     = "green" if 200 <= status < 300 else "red" if status >= 400 else "yellow"
        table.add_row(
            ts, s.get("method", "GET"), s.get("host", ""),
            s.get("path", "/")[:35],
            f"[{sc}]{status or '...'}[/]",
            format_bytes(s.get("size", 0)),
        )
    while len(table.rows) < max_rows:
        table.add_row("", "", "", "", "", "")

    kw = keylog_watcher
    key_count   = kw.key_count if kw else 0
    klog_exists = kw.keylog_exists() if kw else False
    klog_path   = kw.keylog_path_str if kw else DEFAULT_KEYLOG
    instruction = Text.assemble(
        ("\n  Setup: ", "bold white"),
        ("Press [L] to launch Chrome with SSLKEYLOGFILE enabled\n", "cyan"),
        ("  Key log path: ", "bold white"), (klog_path + "\n", "dim"),
        ("  TLS keys captured: ", "bold white"), (f"{key_count}\n", "bold yellow"),
        ("  Log file exists: ", "bold white"),
        ("[green]Yes[/]\n" if klog_exists else "[red]No[/]\n",),
        ("\n  Note: Only decrypts YOUR OWN browser traffic.\n", "dim italic"),
        ("  Use [H] to return to this view after browsing.", "dim"),
    )
    content = Columns([table, Panel(instruction, title="[dim]Setup Guide[/]", border_style="dim", expand=False, width=50)], expand=True)
    return Panel(content, title="[magenta]HTTPS Decrypted Sessions  (SSLKEYLOGFILE)[/]", border_style="magenta")

def make_proxy_panel(height: int) -> Panel:
    if not dns_proxy:
        return Panel(Align.center(Text("DNS Proxy not initialized.", style="dim")),
                     title="[red]DNS Proxy[/]", border_style="red")

    stats = dns_proxy.get_stats()
    log   = dns_proxy.get_log(max(1, height - 12))

    table = Table(expand=True, border_style="bright_black", padding=(0, 1))
    table.add_column("Time",       width=10, style="dim",     no_wrap=True)
    table.add_column("Client IP",  width=16, style="bold cyan", no_wrap=True)
    table.add_column("Action",     width=9,  justify="center", no_wrap=True)
    table.add_column("Domain",     style="white")

    for entry in log:
        ts      = time.strftime("%H:%M:%S", time.localtime(entry["timestamp"]))
        blocked = entry["blocked"]
        action  = "[red]BLOCKED[/]" if blocked else "[green]ALLOWED[/]"
        table.add_row(ts, entry["src_ip"], action, entry["domain"])
    while len(table.rows) < max(1, height - 12):
        table.add_row("", "", "", "")

    is_running = dns_proxy.running
    err        = dns_proxy.start_error

    stat_text = Text.assemble(
        ("Status:       ", "bold white"),
        ("[bold green]RUNNING[/]\n" if is_running else f"[bold red]STOPPED[/] {err}\n",),
        ("Listen IP:    ", "bold white"), ("0.0.0.0:53\n", "dim"),
        ("Upstream DNS: ", "bold white"), ("8.8.8.8\n", "dim"),
        ("Blocklist:    ", "bold white"), (f"{stats['blocklist_size']} domains\n", "yellow"),
        ("Blocked:      ", "bold white"), (f"{stats['blocked']}\n", "red"),
        ("Forwarded:    ", "bold white"), (f"{stats['allowed']}\n", "green"),
        ("\n[dim]To use: set this machine's IP as DNS\non other devices / router DHCP.[/]",),
    )
    stat_panel = Panel(stat_text, title="[dim]Proxy Stats[/]", border_style="dim", expand=False, width=38)
    content = Columns([table, stat_panel], expand=True)
    return Panel(content, title="[red]DNS Proxy Log  (Pi-hole style)[/]", border_style="red")

def make_parental_panel(height: int) -> Panel:
    if not parental_ctrl:
        return Panel(Align.center(Text("Parental controller not initialized.", style="dim")),
                     title="[orange3]Parental Controls[/]", border_style="orange3")

    rules = parental_ctrl.get_rules()
    cat_sizes = parental_ctrl.get_category_sizes()

    rule_table = Table(expand=True, border_style="bright_black", padding=(0, 1))
    rule_table.add_column("#",        width=3,  style="dim",          no_wrap=True)
    rule_table.add_column("Label",    width=18, style="white",         no_wrap=True)
    rule_table.add_column("Device",   width=16, style="cyan",          no_wrap=True)
    rule_table.add_column("Category", width=18,                        no_wrap=True)
    rule_table.add_column("Schedule", width=22, style="dim",           no_wrap=True)
    rule_table.add_column("Active",   width=7,  justify="center",      no_wrap=True)
    rule_table.add_column("State",    width=8,  justify="center",      no_wrap=True)

    max_rule_rows = max(1, height - 14)
    for i, rule in enumerate(rules[:max_rule_rows]):
        active = rule.is_active()
        label_str = CATEGORY_LABELS.get(rule.category, rule.category)
        schedule  = f"{rule.start_time.strftime('%H:%M')}-{rule.end_time.strftime('%H:%M')}  {rule.days_str()}"
        rule_table.add_row(
            str(i),
            rule.label[:18],
            rule.device_ip,
            label_str,
            schedule,
            "[bold green]YES[/]" if active else "[dim]no[/]",
            "[green]ON[/]" if rule.enabled else "[red]OFF[/]",
        )
    while rule_table.row_count < max_rule_rows:
        rule_table.add_row("", "", "", "", "", "", "")

    cat_lines = []
    for cat, label in CATEGORY_LABELS.items():
        size = cat_sizes.get(cat, 0)
        cat_lines.append(f"  {label}: [dim]{size} domains[/]")
    cat_text = Text.from_markup("\n".join(cat_lines) + "\n\n[dim]Rules are enforced via DNS Proxy.\nRequires Module 4 (DNS Proxy) running.[/]")
    cat_panel = Panel(cat_text, title="[dim]Categories[/]", border_style="dim", expand=False, width=36)

    content = Columns([rule_table, cat_panel], expand=True)
    return Panel(content, title="[orange3]Parental Controls / Domain Blocker[/]", border_style="orange3")

def build_layout(console_height: int) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="stats",  size=5),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    body_height = max(5, console_height - 11)
    layout["header"].update(make_header())
    layout["stats"].update(make_stats_row())
    layout["footer"].update(make_footer())

    if current_view == VIEW_MAIN:
        layout["body"].split_row(
            Layout(name="devices", ratio=2),
            Layout(name="stream",  ratio=3),
        )
        layout["devices"].update(make_devices_panel(body_height))
        layout["stream"].update(make_packet_panel(body_height))
    elif current_view == VIEW_DNS:
        layout["body"].update(make_dns_panel(body_height))
    elif current_view == VIEW_HTTPS:
        layout["body"].update(make_https_panel(body_height))
    elif current_view == VIEW_PROXY:
        layout["body"].update(make_proxy_panel(body_height))
    elif current_view == VIEW_PARENTAL:
        layout["body"].update(make_parental_panel(body_height))

    return layout

def make_footer() -> Panel:
    st = get_status()
    if st:
        return Panel(Align.center(Text(st, style="bold yellow")), border_style="yellow")
    controls = Text.from_markup(
        "[bold yellow][1][/] Main  [bold yellow][2][/] DNS  "
        "[bold yellow][3][/] HTTPS  [bold yellow][4][/] Proxy  "
        "[bold yellow][5][/] Rules  |  "
        "[bold yellow][P][/] Pause  [bold yellow][C][/] Clear  "
        "[bold yellow][F][/] Filter  [bold yellow][L][/] Launch Chrome  "
        "[bold yellow][Q][/] Quit"
    )
    return Panel(Align.center(controls), border_style="cyan")

def detect_local_network(iface_info: Dict[str, str]) -> None:
    global local_ip, local_network
    ip_str = iface_info.get("ip", "")
    if not ip_str or ip_str in ("Unknown", "0.0.0.0", "127.0.0.1"):
        return
    try:
        mask = "255.255.255.0"
        try:
            import netifaces2 as netifaces
            iface_name = iface_info.get("name", "")
            addrs = netifaces.ifaddresses(iface_name)
            inet  = addrs.get(netifaces.AF_INET, [{}])[0]
            mask  = inet.get("netmask", mask)
        except Exception:
            pass
        local_ip      = ip_str
        local_network = ipaddress.IPv4Network(f"{ip_str}/{mask}", strict=False)
    except Exception:
        pass

def main():
    global paused, active_filter, captured_packets, total_bytes
    global current_view
    global dns_monitor, keylog_watcher, https_log
    global router_client, dns_proxy, parental_ctrl

    console = Console()
    console.clear()

    # 1. Adapter selection
    console.print(Panel(Align.center("[bold cyan]AG-SNIFF  NETWORK MONITORING SUITE[/]"), border_style="cyan"))
    console.print("[*] Retrieving network interfaces...")
    interfaces = get_interfaces()
    if not interfaces:
        console.print("[red]No interfaces found.[/red]"); sys.exit(1)

    iface_table = Table(title="Available Interfaces", border_style="cyan", expand=True)
    iface_table.add_column("Index",       justify="center", style="bold yellow", width=8)
    iface_table.add_column("Description", style="white")
    iface_table.add_column("IP Address",  style="green",    width=20)
    iface_table.add_column("MAC Address", style="dim",      width=20)
    for idx, iface in enumerate(interfaces):
        iface_table.add_row(str(idx), iface["description"], iface["ip"], iface["mac"])
    console.print(iface_table)

    selected_idx = 0
    while True:
        try:
            default = "8" if len(interfaces) > 8 else "0"
            choice  = input(f"\nSelect adapter index (0-{len(interfaces)-1}, default {default}): ").strip()
            if not choice: choice = default
            selected_idx = int(choice)
            if 0 <= selected_idx < len(interfaces): break
            console.print(f"[red]Range is 0-{len(interfaces)-1}.[/red]")
        except ValueError:
            console.print("[red]Enter a valid integer.[/red]")

    selected_iface = interfaces[selected_idx]
    console.print(f"\n[green][+] Adapter: {selected_iface['description']} ({selected_iface['ip']})[/green]")

    detect_local_network(selected_iface)
    if local_network:
        console.print(f"[cyan][+] Local subnet: {local_network}  (host: {local_ip})[/cyan]")
    else:
        console.print("[yellow][!] Subnet not detected.[/yellow]")

    # 2. Initialise all modules
    console.print("[*] Initialising modules...")

    dns_monitor    = DnsMonitor()
    keylog_watcher = TlsKeyLogWatcher()
    https_log      = HttpsSessionLog()
    router_client  = RouterClient()

    dns_proxy = DnsProxy()
    if dns_proxy.start():
        console.print("[green][+] DNS Proxy started on port 53 (Admin mode).[/green]")
        dns_proxy.load_blocklist_file(os.path.join("data", "blocklists", "ads.txt"))
    else:
        console.print(f"[yellow][!] DNS Proxy: {dns_proxy.start_error}[/yellow]")

    parental_ctrl = ParentalController(dns_proxy=dns_proxy)

    keylog_watcher.start()
    console.print(f"[cyan][*] Key log watcher started: {keylog_watcher.keylog_path_str}[/cyan]")

    console.print("[*] Starting packet capture engine...")
    time.sleep(1)

    sniffer = PacketSniffer(selected_iface["id"], packet_callback)
    sniffer.start()

    filters_list = ["ALL", "TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "OTHER"]
    filter_idx   = 0

    try:
        _, height = console.size
        with Live(build_layout(height), console=console, screen=True, auto_refresh=False) as live:
            while sniffer.running:
                _, height = console.size
                update_packet_rate()
                live.update(build_layout(height), refresh=True)

                try:
                    if msvcrt.kbhit():
                        key = msvcrt.getch().decode("utf-8", errors="ignore").lower()
                        if key == "q":
                            break
                        elif key == "p":
                            paused = not paused
                            set_status("Paused" if paused else "Resumed")
                        elif key == "c":
                            captured_packets = []
                            total_bytes = 0
                            for k in protocol_counts: protocol_counts[k] = 0
                            with devices_lock: devices.clear()
                            if dns_monitor: dns_monitor.clear()
                            if https_log:   https_log.clear()
                            set_status("All logs cleared")
                        elif key == "f":
                            filter_idx    = (filter_idx + 1) % len(filters_list)
                            active_filter = filters_list[filter_idx]
                            set_status(f"Filter: {active_filter}")
                        elif key == "l":
                            ok = launch_browser_with_keylog(keylog_watcher.keylog_path_str)
                            set_status("Browser launched with SSLKEYLOGFILE" if ok else "Browser not found")
                        elif key == "1":
                            current_view = VIEW_MAIN
                        elif key == "2":
                            current_view = VIEW_DNS
                        elif key == "3":
                            current_view = VIEW_HTTPS
                        elif key == "4":
                            current_view = VIEW_PROXY
                        elif key == "5":
                            current_view = VIEW_PARENTAL
                except Exception:
                    pass
                time.sleep(0.05)

    except KeyboardInterrupt:
        pass
    finally:
        console.clear()
        console.print("[*] Shutting down...")
        sniffer.stop()
        keylog_watcher.stop()
        if dns_proxy: dns_proxy.stop()
        console.print("[+] All modules stopped. Goodbye!")


if __name__ == "__main__":
    main()