import asyncio
import time

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from blocker import Blocker
from capture import TrafficCapture

app = FastAPI(title="Docker Network Monitor", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

capture = TrafficCapture()
blocker = Blocker()


# ------------------------------------------------------------------ #
#  Request models                                                      #
# ------------------------------------------------------------------ #


class MonitorRequest(BaseModel):
    container_id: str


class BlockRequest(BaseModel):
    hostname: str
    container_id: str
    action: str  # "block" | "unblock"


# ------------------------------------------------------------------ #
#  REST endpoints                                                      #
# ------------------------------------------------------------------ #


@app.get("/api/containers")
async def get_containers():
    return capture.list_containers()


@app.get("/api/traffic")
async def get_traffic():
    return capture.get_traffic_json()


@app.get("/api/status")
async def get_status():
    return {
        "monitoring": capture.current_container_id,
        "container_ip": capture.container_ip,
        "blocked": blocker.get_blocked(),
        "timestamp": time.time(),
    }


@app.post("/api/monitor/start")
async def start_monitor(req: MonitorRequest):
    capture.start(req.container_id)
    return {"status": "monitoring", "container_id": req.container_id}


@app.post("/api/monitor/stop")
async def stop_monitor():
    capture.stop()
    return {"status": "stopped"}


@app.post("/api/monitor/clear")
async def clear_traffic():
    capture.clear()
    return {"status": "cleared"}


@app.post("/api/block")
async def toggle_block(req: BlockRequest):
    if req.action == "block":
        ips = blocker.block_host(req.hostname, req.container_id)
        capture.set_blocked(req.hostname, True)
        return {"status": "blocked", "hostname": req.hostname, "ips": ips}
    else:
        blocker.unblock_host(req.hostname, req.container_id)
        capture.set_blocked(req.hostname, False)
        return {"status": "unblocked", "hostname": req.hostname}


# ------------------------------------------------------------------ #
#  WebSocket — push traffic updates every second                       #
# ------------------------------------------------------------------ #


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            await asyncio.sleep(1)
            await websocket.send_json(
                {
                    "type": "traffic",
                    "data": capture.get_traffic_json(),
                    "monitoring": capture.current_container_id,
                    "blocked": blocker.get_blocked(),
                    "timestamp": time.time(),
                }
            )
    except (WebSocketDisconnect, Exception):
        pass


# ------------------------------------------------------------------ #
#  Static frontend                                                     #
# ------------------------------------------------------------------ #

app.mount("/", StaticFiles(directory="/app/frontend", html=True), name="static")
