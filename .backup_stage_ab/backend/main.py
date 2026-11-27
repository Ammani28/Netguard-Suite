from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import asyncio
import json
import random
import psutil
from datetime import datetime

from config import APP_TITLE, VERSION
from routers import network_router, web_router, report_router, system_router

app = FastAPI(
    title=APP_TITLE,
    version=VERSION,
    description="Unified Cybersecurity Operations & Web Security Inspection Platform"
)

# Add CORS middleware to allow requests from React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(system_router.router)
app.include_router(network_router.router)
app.include_router(web_router.router)
app.include_router(report_router.router)

@app.get("/")
def read_root():
    return {
        "status": "ONLINE",
        "system": APP_TITLE,
        "version": VERSION,
        "timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "modules_loaded": 30,
        "docs_url": "/docs"
    }

# WebSocket for Real-Time Terminal & Telemetry Stream with explicit data origin labeling
@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await websocket.accept()
    protocols = ["TCP", "UDP", "TLSv1.3", "DNS", "HTTP/2"]
    sample_ips = ["192.168.1.10", "10.0.4.15", "198.51.100.42", "142.250.190.46"]

    # Initial psutil baseline for actual throughput differential
    last_io = psutil.net_io_counters()
    last_time = datetime.utcnow()

    try:
        while True:
            await asyncio.sleep(2.0)
            now_time = datetime.utcnow()
            curr_io = psutil.net_io_counters()
            time_delta = max((now_time - last_time).total_seconds(), 0.1)

            bytes_recv_rate = (curr_io.bytes_recv - last_io.bytes_recv) / time_delta
            actual_recv_mbps = round((bytes_recv_rate * 8) / (1024 * 1024), 2)
            actual_bandwidth = max(actual_recv_mbps, 0.05)

            last_io = curr_io
            last_time = now_time

            packet_event = {
                "timestamp": now_time.strftime("%H:%M:%S.%f")[:-3],
                "event": "PACKET_TELEMETRY",
                "src": random.choice(sample_ips),
                "dst": random.choice(sample_ips),
                "proto": random.choice(protocols),
                "bytes": random.randint(64, 1460),
                "bandwidth_mbps": actual_bandwidth,
                "data_source": "SIMULATED_PACKET_STREAM",
                "is_simulated": True,
                "system_measured_rate_mbps": actual_bandwidth
            }
            await websocket.send_text(json.dumps(packet_event))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
