# AG-SNIFF: Network Monitoring Suite

A full-featured **network monitoring suite** with a Python backend (FastAPI + Scapy) and two frontends — a **high-fidelity web dashboard** and a **multi-view terminal UI (TUI)**. The suite provides real-time packet capture, LAN device discovery, DNS activity monitoring, HTTPS traffic decryption (your own device), a Pi-hole-style DNS proxy, and parental controls with schedule-based domain blocking.

---

## Features

### Core Packet Sniffer
- **Real-time streaming** — captures and streams parsed frames via WebSockets
- **Dual capture modes** — Layer 2 (Npcap) with Layer 3 raw socket fallback
- **Protocol decoding** — TCP, UDP, ICMP, ARP, DNS, HTTP, HTTPS, DHCP
- **Deep packet inspection** — payload hex dump + ASCII view
- **Granular filters** — filter by protocol, text-search across IPs and summaries

### Module 1 — DNS Activity Monitor
- Passively reads DNS packets from the sniffer (no extra setup)
- Shows every domain queried per device on your LAN
- Per-device domain history; DNS queries are unencrypted so all are visible
- TUI view: press **2** for the live DNS feed

### Module 2 — SSLKEYLOGFILE Decryptor
- Decrypts **your own** Chrome / Firefox / Edge HTTPS traffic
- Press **L** in the TUI to launch the browser with key logging enabled
- Watches `~/.ssl_keylog.log` for TLS session keys written by the browser
- TUI view: press **3** for the HTTPS sessions panel

### Module 3 — Router Integration
- Auto-detects your default gateway
- Enriches the device table with **hostnames** via reverse DNS + ARP table
- Attempts to identify router brand (TP-Link, ASUS, Netgear, DD-WRT, OpenWrt)
- No credentials required — uses the system ARP cache

### Module 4 — DNS Proxy (Pi-hole style)
- Runs a local DNS server on port 53 (requires Administrator)
- Logs every DNS query from any device that uses your machine as DNS
- Blocks configured domains (returns NXDOMAIN)
- Ships with curated blocklists: ads, social media, gambling, gaming, streaming
- TUI view: press **4** for the proxy log

### Module 5 — Parental Controls / Domain Blocker
- Schedule-based per-device rules (e.g. block social media 10pm–7am)
- Per-category blocking: Adult, Gambling, Social Media, Gaming, Streaming, Ads
- Rules persisted in `data/rules.json`
- Requires Module 4 (DNS Proxy) to be running
- TUI view: press **5** for the rules panel

---

## Architecture & Tech Stack

| Layer | Technology |
|-------|-----------|
| Packet capture | Python, Scapy |
| Web backend | FastAPI, Uvicorn, WebSockets |
| DNS proxy | Pure Python UDP server (dnslib) |
| TUI | Rich (multi-panel live dashboard) |
| Web frontend | HTML5, Vanilla CSS3 (glassmorphism), JavaScript ES6+, Chart.js |

### Project Structure

```
packet-sniffer/
├── backend/
│   ├── sniffer.py          # Scapy capture engine
│   ├── main.py             # FastAPI web backend
│   ├── tui.py              # Rich terminal dashboard (all 5 modules)
│   ├── dns_monitor.py      # Module 1: DNS activity parser
│   ├── tls_decryptor.py    # Module 2: SSLKEYLOGFILE watcher
│   ├── router_client.py    # Module 3: ARP + gateway integration
│   ├── dns_proxy.py        # Module 4: Pi-hole-style DNS proxy
│   └── parental.py         # Module 5: Schedule-based domain blocker
├── frontend/
│   ├── index.html
│   ├── app.js
│   └── style.css
├── data/
│   ├── rules.json          # Parental control rules
│   └── blocklists/
│       ├── ads.txt
│       ├── social_media.txt
│       ├── gambling.txt
│       ├── gaming.txt
│       ├── streaming.txt
│       └── adult.txt
└── requirements.txt
```

---

## Setup & Run

### Prerequisites
1. **Python 3.8+**
2. **Run as Administrator** — required for packet capture (Scapy) and DNS proxy (port 53)
3. **Npcap** (recommended for full Layer 2 capture on Windows):
   - Download from [npcap.com](https://npcap.com/)
   - Select **"Install Npcap with WinPcap-compatible mode"** during installation

### Installation

```bash
cd "packet sniffer"
pip install -r requirements.txt
```

---

## Running

### Option A — Web Dashboard

Open an **Administrator** terminal:

```bash
python backend/main.py
```

Then open your browser at `http://127.0.0.1:8000`.

### Option B — Terminal UI (TUI)

Open an **Administrator** terminal:

```bash
python backend/tui.py
```

Select your network adapter from the list, then use the keyboard shortcuts below.

---

## TUI Controls

| Key | Action |
|-----|--------|
| `1` | Main view — LAN Devices + Live Packet Stream |
| `2` | DNS Activity Monitor — all queried domains per device |
| `3` | HTTPS Sessions — decrypted browser traffic (your device) |
| `4` | DNS Proxy Log — Pi-hole-style block/allow log |
| `5` | Parental Controls — schedule-based domain block rules |
| `P` | Pause / resume live capture |
| `C` | Clear all logs and statistics |
| `F` | Cycle protocol filter (ALL → TCP → UDP → ICMP → ARP → DNS → HTTP → OTHER) |
| `L` | Launch Chrome with SSLKEYLOGFILE enabled (for HTTPS decryption) |
| `Q` | Stop all modules and quit |

---

## DNS Proxy Setup (for other devices)

To monitor and block domains on **other devices** on your network:

1. Start the TUI as Administrator (DNS Proxy auto-starts on port 53)
2. Find your machine's IP address (shown in the TUI header as `SUBNET`)
3. On each device (or in your router's DHCP settings), set the **DNS server** to your machine's IP
4. All DNS queries from those devices will now appear in the **Proxy Log** (press `4`)

---

## Legal Notice

This tool is intended for **network administrators, developers, and parents** monitoring devices they own or have explicit permission to monitor.

- Intercepting traffic from devices you do not own or have consent for is **illegal** in most jurisdictions
- HTTPS decryption via SSLKEYLOGFILE only works on **your own device**
- DNS proxy monitoring only works on devices configured to use your machine as DNS