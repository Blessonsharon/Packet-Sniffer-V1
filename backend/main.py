import os
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import asyncio
from typing import Set, Optional
import json

from sniffer import get_interfaces, PacketSniffer

app = FastAPI(title="Network Packet Sniffer API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

active_connections: Set[WebSocket] = set()
current_sniffer: Optional[PacketSniffer] = None
sniffer_lock = asyncio.Lock()

class SniffConfig(BaseModel):
    interface_id: str

@app.get("/api/interfaces")
async def list_interfaces():
    return get_interfaces()

def packet_callback(packet_data):
    if not active_connections:
        return
    
    loop = asyncio.get_event_loop()
    if loop.is_running():
        asyncio.run_coroutine_threadsafe(broadcast_packet(packet_data), loop)

async def broadcast_packet(packet_data):
    message = json.dumps(packet_data)
    disconnected = []
    for connection in active_connections:
        try:
            await connection.send_text(message)
        except Exception:
            disconnected.append(connection)
            
    for conn in disconnected:
        active_connections.remove(conn)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        active_connections.discard(websocket)

@app.post("/api/start")
async def start_sniffing(config: SniffConfig):
    global current_sniffer
    async with sniffer_lock:
        if current_sniffer and current_sniffer.running:
            return {"status": "already_running", "interface": current_sniffer.interface}
        
        try:
            current_sniffer = PacketSniffer(config.interface_id, packet_callback)
            current_sniffer.start()
            return {"status": "started", "interface": config.interface_id}
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/stop")
async def stop_sniffing():
    global current_sniffer
    async with sniffer_lock:
        if current_sniffer and current_sniffer.running:
            current_sniffer.stop()
            current_sniffer = None
            return {"status": "stopped"}
        return {"status": "not_running"}

@app.get("/api/status")
async def get_status():
    global current_sniffer
    if current_sniffer and current_sniffer.running:
        return {"status": "running", "interface": current_sniffer.interface}
    return {"status": "stopped", "interface": None}

frontend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
if os.path.exists(frontend_dir):
    app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")
else:
    print(f"Frontend directory not found at: {frontend_dir}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
