# AG-SNIFF: Web-Based Network Packet Sniffer

A premium, interactive web-based network packet sniffer featuring a high-performance Python backend (FastAPI & Scapy) and a high-fidelity glassmorphic web dashboard (HTML, Vanilla CSS, JavaScript) for real-time packet interception, decoding, and analytics.

---

## 🚀 Key Features

* **Real-time Streaming**: Capture network traffic and stream parsed frames instantly to the web frontend using WebSockets.
* **Dual Capture Modes**: Supports low-level Layer 2 sniffing (via Npcap) and native Layer 3 raw socket fallback.
* **Live Analytics**: Dynamic charts powered by Chart.js displaying real-time protocol shares (TCP, UDP, ICMP, DNS, etc.) and packet capture rates.
* **Deep Packet Inspection**: Slide-out inspection drawer for detailed payload analysis featuring text/ASCII translation and formatted hex dump representation.
* **Granular Filters**: Fast client-side filtering by protocol types and text-search across packet headers, IPs, summaries, and payloads.

---

## 🛠️ Architecture & Tech Stack

* **Backend**: Python, FastAPI, Scapy, Uvicorn, Websockets
* **Frontend**: HTML5, Vanilla CSS3 (Glassmorphism), JavaScript (ES6+), Chart.js (CDN)

---

## 📋 Implementation Plan (3-Phase Development)

### Phase 1: Environment & Core Packet Capture
* Enumerate active OS network interfaces dynamically.
* Decode network frames (L2/L3) and extract packet properties (addressing, ports, lengths, payloads).
* Implement L3RawSocket fallback when packet drivers are not present.

### Phase 2: REST API & WebSocket Communication
* Set up a FastAPI server with control endpoints (`/api/start`, `/api/stop`, `/api/interfaces`).
* Build an asynchronous WebSocket hub to queue and broadcast packet events to client browsers.

### Phase 3: High-Fidelity Web UI & Visual Analytics
* Implement a dark-mode cyberpunk design with glassmorphic cards and live status indicators.
* Add packet streams, custom protocol badges, metrics tracking, filters, and hex-decoder inspect tabs.

---

## ⚡ Setup & Run Instructions

### Prerequisites
1. **Python 3.8+** installed.
2. **Npcap** (Recommended for full Windows L2 capture):
   * Download and install from [npcap.com](https://npcap.com/).
   * Select **"Install Npcap with WinPcap-compatible mode"** during installation.

### Installation
1. Clone the repository and navigate to the project directory:
   ```bash
   cd "C:\Users\steve watson\OneDrive\Desktop\packet sniffer"
   ```
2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### Running the Application

You can run the packet sniffer in either Web Dashboard mode or Terminal UI (TUI) mode.

#### Option A: Web Dashboard (High-Fidelity Interface)
1. **Run as Administrator** (Low-level socket bindings require elevated privileges):
   * Open your command prompt/terminal as Administrator.
   * Run the FastAPI server:
     ```bash
     python backend/main.py
     ```
2. **Access the Web Dashboard**:
   * Open your browser and navigate to `http://127.0.0.1:8000`.
   * Select an adapter from the interface dropdown and click **Start Sniffing**.

#### Option B: Terminal Dashboard (TUI)
1. **Run the TUI directly in your terminal**:
   ```bash
   python backend/tui.py
   ```
2. **Select your network adapter index** from the printed list (e.g., `8` for Fallback Loopback or your physical Wi-Fi interface index).
3. **Controls**:
   * `P`: Pause / resume live capture.
   * `C`: Clear capture buffers and statistics.
   * `F`: Cycle through protocol filters (ALL, TCP, UDP, ICMP, ARP, DNS, HTTP, OTHER).
   * `Q`: Safely stop engine and quit application.
