let packets = [];
const maxRenderedPackets = 1000;
let totalPackets = 0;
let totalBytes = 0;
let packetRate = 0;
let packetCountSec = 0;
let rateInterval = null;
let ws = null;
let currentStatus = 'stopped';
let protocolChart = null;

const interfaceSelect = document.getElementById('interface-select');
const btnStart = document.getElementById('btn-start');
const btnStop = document.getElementById('btn-stop');
const statusDot = document.querySelector('.status-dot');
const statusText = document.getElementById('status-text');
const searchInput = document.getElementById('search-input');
const btnClear = document.getElementById('btn-clear');
const packetTbody = document.getElementById('packet-tbody');

const statTotal = document.getElementById('stat-total');
const statBytes = document.getElementById('stat-bytes');
const statRate = document.getElementById('stat-rate');

const detailDrawer = document.getElementById('detail-drawer');
const btnCloseDrawer = document.getElementById('btn-close-drawer');
const detailTime = document.getElementById('detail-time');
const detailProto = document.getElementById('detail-proto');
const detailSrc = document.getElementById('detail-src');
const detailDst = document.getElementById('detail-dst');
const detailLen = document.getElementById('detail-len');
const detailPayload = document.getElementById('detail-payload');
const detailHex = document.getElementById('detail-hex');

const filters = {
    TCP: document.getElementById('filter-tcp'),
    UDP: document.getElementById('filter-udp'),
    ICMP: document.getElementById('filter-icmp'),
    ARP: document.getElementById('filter-arp'),
    DNS: document.getElementById('filter-dns'),
    HTTP: document.getElementById('filter-http')
};

const protocolStats = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    ARP: 0,
    DNS: 0,
    HTTP: 0,
    Other: 0
};

document.addEventListener('DOMContentLoaded', () => {
    initChart();
    fetchInterfaces();
    checkStatus();
    setupWebSocket();

    btnStart.addEventListener('click', startSniffing);
    btnStop.addEventListener('click', stopSniffing);
    btnClear.addEventListener('click', clearLogs);
    btnCloseDrawer.addEventListener('click', closeDrawer);
    
    Object.values(filters).forEach(checkbox => {
        checkbox.addEventListener('change', renderPackets);
    });
    searchInput.addEventListener('input', renderPackets);
    
    rateInterval = setInterval(() => {
        packetRate = packetCountSec;
        statRate.textContent = `${packetRate}/s`;
        packetCountSec = 0;
    }, 1000);
});

function initChart() {
    const ctx = document.getElementById('protocolChart').getContext('2d');
    protocolChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(protocolStats),
            datasets: [{
                data: Object.values(protocolStats),
                backgroundColor: [
                    '#00bcd4',
                    '#2196f3',
                    '#ff9800',
                    '#4caf50',
                    '#9c27b0',
                    '#e91e63',
                    '#8a99ad'
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            cutout: '70%'
        }
    });
}

function updateChart() {
    if (!protocolChart) return;
    protocolChart.data.datasets[0].data = Object.values(protocolStats);
    protocolChart.update();
}

async function fetchInterfaces() {
    try {
        const response = await fetch('/api/interfaces');
        const interfaces = await response.json();
        
        interfaceSelect.innerHTML = '';
        if (interfaces.length === 0) {
            interfaceSelect.innerHTML = '<option value="" disabled>No interfaces found</option>';
            return;
        }
        
        interfaces.forEach(iface => {
            const option = document.createElement('option');
            option.value = iface.id;
            option.textContent = `${iface.description} (${iface.ip})`;
            interfaceSelect.appendChild(option);
        });
        
        btnStart.disabled = false;
    } catch (error) {
        console.error('Error fetching interfaces:', error);
        interfaceSelect.innerHTML = '<option value="" disabled>Failed to load interfaces</option>';
    }
}

async function checkStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        updateStatusUI(data.status, data.interface);
    } catch (error) {
        console.error('Error checking status:', error);
    }
}

async function startSniffing() {
    const interfaceId = interfaceSelect.value;
    if (!interfaceId) return;

    try {
        const response = await fetch('/api/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ interface_id: interfaceId })
        });
        const data = await response.json();
        if (data.status === 'started' || data.status === 'already_running') {
            updateStatusUI('running', interfaceId);
        }
    } catch (error) {
        console.error('Error starting sniffer:', error);
    }
}

async function stopSniffing() {
    try {
        const response = await fetch('/api/stop', { method: 'POST' });
        const data = await response.json();
        if (data.status === 'stopped') {
            updateStatusUI('stopped');
        }
    } catch (error) {
        console.error('Error stopping sniffer:', error);
    }
}

function updateStatusUI(status, interfaceId = null) {
    currentStatus = status;
    if (status === 'running') {
        document.body.classList.add('sniffing');
        statusDot.className = 'status-dot active';
        statusText.textContent = `Sniffing on ${interfaceId || 'Interface'}`;
        btnStart.disabled = true;
        btnStop.disabled = false;
        interfaceSelect.disabled = true;
    } else {
        document.body.classList.remove('sniffing');
        statusDot.className = 'status-dot';
        statusText.textContent = 'Stopped';
        btnStart.disabled = false;
        btnStop.disabled = true;
        interfaceSelect.disabled = false;
    }
}

function setupWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    
    ws = new WebSocket(wsUrl);
    
    ws.onmessage = (event) => {
        const packet = JSON.parse(event.data);
        if (packet.error) {
            alert(packet.error);
            updateStatusUI('stopped');
            return;
        }
        processIncomingPacket(packet);
    };

    ws.onclose = () => {
        console.log('WebSocket connection closed. Reconnecting...');
        setTimeout(setupWebSocket, 3000);
    };
}

function processIncomingPacket(packet) {
    totalPackets++;
    totalBytes += packet.length;
    packetCountSec++;
    
    statTotal.textContent = totalPackets.toLocaleString();
    statBytes.textContent = formatBytes(totalBytes);
    
    let protoCategory = 'Other';
    const proto = packet.protocol.toUpperCase();
    
    if (proto === 'TCP') protoCategory = 'TCP';
    else if (proto === 'UDP') protoCategory = 'UDP';
    else if (proto === 'ICMP') protoCategory = 'ICMP';
    else if (proto === 'ARP') protoCategory = 'ARP';
    else if (proto === 'DNS') protoCategory = 'DNS';
    else if (proto === 'HTTP' || proto === 'HTTPS') protoCategory = 'HTTP';
    
    protocolStats[protoCategory]++;
    updateChart();

    packets.unshift(packet);
    
    if (packets.length > maxRenderedPackets) {
        packets.pop();
    }

    renderPackets();
}

function renderPackets() {
    const searchQuery = searchInput.value.toLowerCase();
    
    const filteredPackets = packets.filter(pkt => {
        const proto = pkt.protocol.toUpperCase();
        let isProtoAllowed = false;
        
        if (proto === 'TCP' && filters.TCP.checked) isProtoAllowed = true;
        else if (proto === 'UDP' && filters.UDP.checked) isProtoAllowed = true;
        else if (proto === 'ICMP' && filters.ICMP.checked) isProtoAllowed = true;
        else if (proto === 'ARP' && filters.ARP.checked) isProtoAllowed = true;
        else if (proto === 'DNS' && filters.DNS.checked) isProtoAllowed = true;
        else if ((proto === 'HTTP' || proto === 'HTTPS') && filters.HTTP.checked) isProtoAllowed = true;
        else if (proto !== 'TCP' && proto !== 'UDP' && proto !== 'ICMP' && proto !== 'ARP' && proto !== 'DNS' && proto !== 'HTTP' && proto !== 'HTTPS') {
            isProtoAllowed = true;
        }

        if (!isProtoAllowed) return false;

        if (searchQuery) {
            const src = pkt.src_ip.toLowerCase();
            const dst = pkt.dst_ip.toLowerCase();
            const sum = pkt.summary.toLowerCase();
            const payload = (pkt.payload || '').toLowerCase();
            return src.includes(searchQuery) || dst.includes(searchQuery) || sum.includes(searchQuery) || payload.includes(searchQuery);
        }

        return true;
    });

    packetTbody.innerHTML = '';

    if (filteredPackets.length === 0) {
        packetTbody.innerHTML = `
            <tr class="placeholder-row">
                <td colspan="6">No packets match active filters.</td>
            </tr>
        `;
        return;
    }

    filteredPackets.forEach((pkt, index) => {
        const tr = document.createElement('tr');
        tr.dataset.index = index;
        tr.addEventListener('click', () => showPacketDetails(pkt));

        const timeStr = new Date(pkt.timestamp * 1000).toLocaleTimeString();
        const protoLower = pkt.protocol.toLowerCase();

        tr.innerHTML = `
            <td>${timeStr}</td>
            <td><span class="badge-proto ${protoLower}">${pkt.protocol}</span></td>
            <td>${pkt.src_ip}</td>
            <td>${pkt.dst_ip}</td>
            <td>${pkt.length}</td>
            <td class="mono">${escapeHtml(pkt.summary)}</td>
        `;

        packetTbody.appendChild(tr);
    });
}

function showPacketDetails(pkt) {
    const timeStr = new Date(pkt.timestamp * 1000).toLocaleString();
    detailTime.textContent = timeStr;
    detailProto.textContent = pkt.protocol;
    detailProto.className = `badge-proto ${pkt.protocol.toLowerCase()}`;
    detailSrc.textContent = pkt.src_ip;
    detailDst.textContent = pkt.dst_ip;
    detailLen.textContent = `${pkt.length} bytes`;
    
    detailPayload.textContent = pkt.payload ? pkt.payload : 'No decoded payload available';
    detailHex.textContent = pkt.payload_hex ? formatHex(pkt.payload_hex) : 'No hex representation';
    
    detailDrawer.classList.add('open');
}

function closeDrawer() {
    detailDrawer.classList.remove('open');
}

function clearLogs() {
    packets = [];
    totalPackets = 0;
    totalBytes = 0;
    statTotal.textContent = '0';
    statBytes.textContent = '0 B';
    
    Object.keys(protocolStats).forEach(key => protocolStats[key] = 0);
    updateChart();
    
    renderPackets();
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatHex(hexStr) {
    let result = '';
    for (let i = 0; i < hexStr.length; i += 32) {
        const chunk = hexStr.slice(i, i + 32);
        let formattedChunk = '';
        for (let j = 0; j < chunk.length; j += 2) {
            formattedChunk += chunk.slice(j, j + 2) + ' ';
        }
        result += formattedChunk.trim() + '\n';
    }
    return result.trim();
}

function escapeHtml(text) {
    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
