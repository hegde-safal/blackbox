"""
app.py — FastAPI Integrity-Aware Dashboard

Remote dashboard for the Tamper-Evident IoT Black Box.
Provides:
    - Log file upload and verification
    - Real-time integrity status display
    - Interactive Plotly visualizations
    - Dispute report generation (JSON + Markdown)
    - Device overview with chain status

Per PRD Phase 6: "Remote integrity-aware dashboard"
"""

from __future__ import annotations

import json
import math
import tempfile
import os
from datetime import datetime, timezone
from pathlib import Path

import plotly
import uvicorn
from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
import asyncio
import random
import threading
import paho.mqtt.client as mqtt
import requests
import ssl
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from dashboard.core.hash_chain import (
    LogRecord,
    VerificationResult,
    verify_chain,
    GENESIS_HASH,
    compute_merkle_root,
    generate_merkle_proof,
    verify_merkle_proof,
)
from dashboard.core.verify import analyze_sensor_data, analyze_timestamps
from dashboard.core.report import generate_json_report, generate_markdown_report
from dashboard.core.visualize import create_integrity_dashboard

# ── App Setup ─────────────────────────────────────────────────────────────────

app = FastAPI(
    title="Tamper-Evident Black Box Dashboard",
    description="Integrity-aware dashboard for IoT black box log verification",
    version="1.0.0",
)

BASE_DIR = Path(__file__).parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

# Ensure directories exist
TEMPLATES_DIR.mkdir(exist_ok=True)
STATIC_DIR.mkdir(exist_ok=True)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# In-memory store for uploaded logs (in production this would be a database)
uploaded_logs: dict[str, dict] = {}

# SSE Connected Clients (Queue per client)
sse_clients: set[asyncio.Queue] = set()
last_telemetry = None

# ── Anomaly Detection State ───────────────────────────────────────────────────
telemetry_windows: dict[str, list[float]] = {
    "temperature": [],
    "humidity": [],
    "vibration": [],
    "pitch": [],
    "roll": [],
    "door_state": []
}
WINDOW_SIZE = 30
EWMA_ALPHA = 0.25
ewma_estimates: dict[str, float] = {
    "temperature": None,
    "humidity": None,
    "vibration": None
}

# ── Webhook Notification System ───────────────────────────────────────────────
TWILIO_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM = os.getenv("TWILIO_PHONE_NUMBER", "+19724743522")
TWILIO_TO = os.getenv("ADMIN_PHONE_NUMBER", "+919980694164")

def send_sms_alert(threat_score, details):
    """Trigger Twilio SMS Notification for high-threat events."""
    message = f"🚨 CRYONODE ALERT: Tamper detected! Threat Score: {threat_score}. Details: {details}"
    print(f"\n[WEBHOOK] Triggering SMS Notification -> {TWILIO_TO}")
    print(f"[WEBHOOK] Payload: {message}")
    
    if TWILIO_SID and TWILIO_TOKEN:
        try:
            auth = (TWILIO_SID, TWILIO_TOKEN)
            url = f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/Messages.json"
            
            # Ensure numbers DO NOT have whatsapp: prefix
            from_number = TWILIO_FROM.replace("whatsapp:", "")
            to_number = TWILIO_TO.replace("whatsapp:", "")
            
            data = {"From": from_number, "To": to_number, "Body": message}
            requests.post(url, auth=auth, data=data, timeout=5)
            print("[WEBHOOK] SMS Sent Successfully via Twilio API.")
        except Exception as e:
            print(f"[WEBHOOK ERROR] Failed to send SMS: {e}")
    else:
        print("[WEBHOOK] (Simulated - Twilio credentials not set. Add ENV vars to enable actual SMS alerts).")

# ── MQTT Client Setup ─────────────────────────────────────────────────────────

# Store the asyncio event loop for thread-safe cross-thread operations
main_loop = None

def on_mqtt_connect(client, userdata, flags, rc):
    print(f"[MQTT] Connected to HiveMQ Broker with result code {rc}")
    client.subscribe("cryonode/DEV-CC-LIVE-001/telemetry")

def on_mqtt_subscribe(client, userdata, mid, granted_qos):
    print(f"[MQTT] Successfully subscribed to topic! QoS: {granted_qos}")

def on_mqtt_disconnect(client, userdata, rc):
    print(f"[MQTT WARNING] Disconnected from Broker! rc={rc}")

def on_mqtt_message(client, userdata, msg):
    global last_telemetry
    try:
        raw_payload = msg.payload.decode("utf-8")
        print(f"\n[MQTT DUMP] Received {len(raw_payload)} bytes: {raw_payload[:150]}...")
        
        parsed = json.loads(raw_payload)
        
        # Support both legacy "payload"-wrapped format and strict LogRecord format
        if "payload" in parsed:
            payload_data = parsed["payload"]
            device_id = payload_data.get("device_id", "unknown")
            temperature = float(payload_data.get("temperature", 0.0))
            humidity = float(payload_data.get("humidity", 0.0))
            vibration = float(payload_data.get("vibration", 0.0))
            pitch = float(payload_data.get("pitch", 0.0))
            roll = float(payload_data.get("roll", 0.0))
            door_state = int(payload_data.get("door_state", 0))
            threat_score = int(payload_data.get("threat_score", 0))
            
            data = {
                "device_id": device_id,
                "index": payload_data.get("index", 0),
                "timestamp": payload_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
                "metadata": {
                    "pitch": pitch,
                    "roll": roll,
                    "threat_score": threat_score,
                }
            }
        else:
            data = parsed
            meta = data.get("metadata", {})
            threat_score = meta.get("threat_score", 0)
            pitch = meta.get("pitch", 0.0)
            roll = meta.get("roll", 0.0)
            
            temperature = 0.0
            humidity = 0.0
            vibration = 0.0
            door_state = 0
            
            for reading in data.get("readings", []):
                if reading["sensor_type"] == "temperature":
                    temperature = reading["value"]
                elif reading["sensor_type"] == "humidity":
                    humidity = reading["value"]
                elif reading["sensor_type"] == "vibration":
                    vibration = reading["value"]
                elif reading["sensor_type"] == "door_state":
                    door_state = reading["value"]
        
        # Check for alerts
        if threat_score >= 50 or door_state >= 1.0:
            # Prevent spamming alerts every second
            if not getattr(on_mqtt_message, "alert_sent", False):
                send_sms_alert(threat_score, f"Door: {door_state}, Temp: {temperature}C")
                on_mqtt_message.alert_sent = True
        else:
            on_mqtt_message.alert_sent = False

        # Statistical Process Control (EWMA / Z-Score Anomaly Detection)
        anomaly_detected = False
        anomaly_reasons = []

        for sensor_name, val in [("temperature", temperature), ("humidity", humidity), ("vibration", vibration)]:
            # 1. Update rolling window
            window = telemetry_windows[sensor_name]
            window.append(val)
            if len(window) > WINDOW_SIZE:
                window.pop(0)

            # 2. Z-Score Anomaly (Spikes)
            if len(window) >= 10:
                mean_val = sum(window) / len(window)
                variance = sum((x - mean_val) ** 2 for x in window) / len(window)
                std_dev = math.sqrt(variance)
                
                if std_dev > 0.01:
                    z_score = (val - mean_val) / std_dev
                    if abs(z_score) > 3.0:
                        anomaly_detected = True
                        anomaly_reasons.append(
                            f"{sensor_name.title()} spike (Z={z_score:+.1f}σ)"
                        )

            # 3. EWMA Anomaly (Drifts)
            prev_ewma = ewma_estimates[sensor_name]
            if prev_ewma is None:
                ewma_estimates[sensor_name] = val
            else:
                new_ewma = EWMA_ALPHA * val + (1 - EWMA_ALPHA) * prev_ewma
                ewma_estimates[sensor_name] = new_ewma
                
                # Check for significant drift from moving average
                # Dynamically set vibration threshold to prevent false alarms from raw m/s^2 sensor noise
                drift_threshold = {
                    "temperature": 2.0,
                    "humidity": 10.0,
                    "vibration": 3.0 if vibration > 2.0 else 0.5
                }.get(sensor_name, 1.0)
                
                if abs(val - prev_ewma) > drift_threshold:
                    anomaly_detected = True
                    anomaly_reasons.append(
                        f"{sensor_name.title()} drift (diff from EWMA={val - prev_ewma:+.1f})"
                    )

        anomaly_reason = "; ".join(anomaly_reasons) if anomaly_detected else ""

        # Multi-Sensor Plausibility Validation
        plausibility_failed = False
        plausibility_reasons = []

        # 1. Update pitch, roll, door_state windows
        for s_name, s_val in [("pitch", pitch), ("roll", roll), ("door_state", door_state)]:
            win = telemetry_windows[s_name]
            win.append(s_val)
            if len(win) > WINDOW_SIZE:
                win.pop(0)

        # Check A: Thermal-Door Correlation
        door_win = telemetry_windows["door_state"]
        temp_win = telemetry_windows["temperature"]
        if len(door_win) >= 3 and all(d >= 1.0 for d in door_win[-3:]) and len(temp_win) >= 3:
            # Only enforce thermal-door correlation if the container was actively cooled (e.g. mean temp < 15.0°C)
            # to prevent false alarms during room-temperature desk testing
            mean_temp = sum(temp_win[-3:]) / 3.0
            if mean_temp < 15.0:
                t_subset = temp_win[-3:]
                temp_spread = max(t_subset) - min(t_subset)
                if temp_spread <= 0.05:
                    plausibility_failed = True
                    plausibility_reasons.append("Thermal-door bypass (door open, temp static)")

        # Check B: Kinetic Mismatch (Acc-Gyro Correlation)
        pitch_win = telemetry_windows["pitch"]
        roll_win = telemetry_windows["roll"]
        
        # Detect true shock events under both m/s^2 (normal ~9.81) and g-unit (normal ~0.1-1.0) representations
        is_shock = False
        if vibration > 15.0 or (0.5 < vibration < 4.0):
            is_shock = True  # Shock / drop in m/s^2
        elif 2.5 <= vibration < 8.0:
            is_shock = True  # Shock in g-units
            
        if is_shock and len(pitch_win) >= 2 and len(roll_win) >= 2:
            p_diff = abs(pitch_win[-1] - pitch_win[-2])
            r_diff = abs(roll_win[-1] - roll_win[-2])
            if p_diff <= 0.05 and r_diff <= 0.05:
                plausibility_failed = True
                plausibility_reasons.append("Kinematic mismatch (shock detected, zero tilt)")

        # Check C: Temp-Humidity Decorrelation
        if len(temp_win) >= 10 and len(telemetry_windows["humidity"]) >= 10:
            t_change = max(temp_win) - min(temp_win)
            h_win = telemetry_windows["humidity"]
            h_change = max(h_win) - min(h_win)
            if t_change >= 2.0 and h_change == 0.0:
                plausibility_failed = True
                plausibility_reasons.append("Sensor decorrelation (temp changed, humidity static)")

        # Check D: Phantom Door Event (Rapid Toggling)
        if len(door_win) >= 6:
            transitions = 0
            for k in range(len(door_win) - 5, len(door_win)):
                if door_win[k] != door_win[k-1]:
                    transitions += 1
            if transitions >= 3:
                plausibility_failed = True
                plausibility_reasons.append("Phantom door toggling (rapid state switches)")

        plausibility_reason = "; ".join(plausibility_reasons) if plausibility_failed else ""
            
        # Re-flatten the payload for the frontend UI (SSE)
        flat_telemetry = {
            "device_id": data.get("device_id"),
            "temperature": temperature,
            "humidity": humidity,
            "vibration": vibration,
            "pitch": pitch,
            "roll": roll,
            "door_state": door_state,
            "threat_score": threat_score,
            "anomaly_detected": anomaly_detected,
            "anomaly_reason": anomaly_reason,
            "plausibility_failed": plausibility_failed,
            "plausibility_reason": plausibility_reason,
        }
        
        last_telemetry = flat_telemetry
        
        # Push to all connected SSE clients (THREAD SAFE)
        if main_loop and main_loop.is_running():
            for q in list(sse_clients):
                main_loop.call_soon_threadsafe(q.put_nowait, flat_telemetry)
                
    except Exception as e:
        print(f"[MQTT ERROR] Failed to process message: {e}")

mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
mqtt_client.on_connect = on_mqtt_connect
mqtt_client.on_subscribe = on_mqtt_subscribe
mqtt_client.on_disconnect = on_mqtt_disconnect
mqtt_client.on_message = on_mqtt_message

@app.on_event("startup")
async def startup_event():
    """Start the MQTT client background thread on app startup."""
    global main_loop
    main_loop = asyncio.get_running_loop()
    
    print("[SYSTEM] Starting SECURE MQTT Client...")
    
    # Configure TLS and Credentials for Private HiveMQ Cloud
    mqtt_client.tls_set(tls_version=ssl.PROTOCOL_TLS_CLIENT)
    mqtt_client.username_pw_set("hegde_safal", "Chappu2122")
    
    try:
        # Use connect_async so FastAPI doesn't block/crash if the cloud broker is asleep or network is slow
        mqtt_client.connect_async("9ca1964a9f8b49e3aa11d05dfd9a07d6.s1.eu.hivemq.cloud", 8883, 60)
    except Exception as e:
        print(f"[MQTT WARNING] Initial async connection setup issue: {e}")
        
    mqtt_thread = threading.Thread(target=mqtt_client.loop_forever, daemon=True)
    mqtt_thread.start()


# ── Helpers ───────────────────────────────────────────────────────────────────

def parse_log_data(data: dict) -> tuple[list[LogRecord], dict]:
    """Parse uploaded JSON log data."""
    records = [LogRecord.from_dict(r) for r in data.get("records", [])]
    metadata = {
        "version": data.get("version", "unknown"),
        "device_id": data.get("device_id", "unknown"),
        "genesis_hash": data.get("genesis_hash", GENESIS_HASH),
        "record_count": data.get("record_count", len(records)),
        "chain_head": data.get("chain_head", ""),
        "exported_at": data.get("exported_at", ""),
    }
    return records, metadata


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Main dashboard page."""
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "logs": uploaded_logs,
            "now": datetime.now(timezone.utc).isoformat(),
        },
    )


@app.post("/api/upload")
async def upload_log(file: UploadFile = File(...)):
    """Upload and verify a log file."""
    try:
        content = await file.read()
        data = json.loads(content.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        return JSONResponse(
            status_code=400,
            content={"error": f"Invalid JSON file: {str(e)}"},
        )

    records, metadata = parse_log_data(data)
    genesis = metadata.get("genesis_hash", GENESIS_HASH)

    # Run verification
    verification = verify_chain(records, genesis_hash=genesis)
    ts_analysis = analyze_timestamps(records)
    sensor_analysis = analyze_sensor_data(records)

    # Store
    log_id = f"{metadata['device_id']}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
    uploaded_logs[log_id] = {
        "id": log_id,
        "filename": file.filename,
        "metadata": metadata,
        "records": records,
        "verification": verification,
        "ts_analysis": ts_analysis,
        "sensor_analysis": sensor_analysis,
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
    }

    return JSONResponse(content={
        "log_id": log_id,
        "device_id": metadata["device_id"],
        "record_count": len(records),
        "is_valid": verification.is_valid,
        "tampered_records": verification.tampered_records,
        "first_tamper_index": verification.first_tamper_index,
        "sensor_stats": sensor_analysis.get("stats", {}),
        "timestamp_issues": len(ts_analysis.get("issues", [])),
    })


@app.get("/api/logs")
async def list_logs():
    """List all uploaded logs."""
    return JSONResponse(content={
        log_id: {
            "id": log_id,
            "filename": info["filename"],
            "device_id": info["metadata"]["device_id"],
            "record_count": info["metadata"]["record_count"],
            "is_valid": info["verification"].is_valid,
            "tampered_records": info["verification"].tampered_records,
            "uploaded_at": info["uploaded_at"],
        }
        for log_id, info in uploaded_logs.items()
    })


@app.get("/api/logs/{log_id}")
async def get_log_detail(log_id: str):
    """Get detailed verification result for a specific log."""
    if log_id not in uploaded_logs:
        return JSONResponse(status_code=404, content={"error": "Log not found"})

    info = uploaded_logs[log_id]
    v = info["verification"]

    tampered_details = []
    for rv in v.records:
        if not rv.is_valid:
            tampered_details.append({
                "index": rv.index,
                "errors": rv.errors,
                "warnings": rv.warnings,
            })

    return JSONResponse(content={
        "log_id": log_id,
        "metadata": info["metadata"],
        "verification": {
            "is_valid": v.is_valid,
            "total_records": v.total_records,
            "valid_records": v.valid_records,
            "tampered_records": v.tampered_records,
            "first_tamper_index": v.first_tamper_index,
            "tampered_details": tampered_details,
        },
        "ts_analysis": info["ts_analysis"],
        "sensor_analysis": {
            "stats": info["sensor_analysis"].get("stats", {}),
            "issue_count": len(info["sensor_analysis"].get("issues", [])),
        },
    })


@app.get("/api/logs/{log_id}/chart")
async def get_log_chart(log_id: str):
    """Get Plotly chart JSON for a specific log."""
    if log_id not in uploaded_logs:
        return JSONResponse(status_code=404, content={"error": "Log not found"})

    info = uploaded_logs[log_id]
    fig = create_integrity_dashboard(
        info["records"],
        info["verification"].records,
        title=f"Integrity Dashboard — {info['metadata']['device_id']}",
    )

    return JSONResponse(content=json.loads(plotly.io.to_json(fig)))


@app.get("/api/logs/{log_id}/report")
async def get_log_report(log_id: str, format: str = "json"):
    """Generate a dispute report for a specific log."""
    if log_id not in uploaded_logs:
        return JSONResponse(status_code=404, content={"error": "Log not found"})

    info = uploaded_logs[log_id]

    if format == "markdown":
        md = generate_markdown_report(
            info["filename"],
            info["metadata"],
            info["verification"],
            info["ts_analysis"],
            info["sensor_analysis"],
        )
        return HTMLResponse(content=f"<pre>{md}</pre>")

    json_report = generate_json_report(
        info["filename"],
        info["metadata"],
        info["verification"],
        info["ts_analysis"],
        info["sensor_analysis"],
    )
    return JSONResponse(content=json_report)


@app.get("/api/logs/{log_id}/verify-record/{record_index}")
async def verify_record_merkle(log_id: str, record_index: int):
    """Generate a Merkle proof and verify a specific record in the log."""
    if log_id not in uploaded_logs:
        return JSONResponse(status_code=404, content={"error": "Log not found"})

    info = uploaded_logs[log_id]
    records = info["records"]

    if record_index < 0 or record_index >= len(records):
        return JSONResponse(status_code=400, content={"error": "Record index out of range"})

    # Checkpoint blocks of size 10
    checkpoint_id = record_index // 10
    start_idx = checkpoint_id * 10
    end_idx = min(start_idx + 9, len(records) - 1)

    block_hashes = [r.hash for r in records[start_idx:end_idx + 1]]
    root_hash = compute_merkle_root(block_hashes)

    local_index = record_index - start_idx
    proof = generate_merkle_proof(block_hashes, local_index)
    target_hash = records[record_index].hash
    is_valid = verify_merkle_proof(target_hash, proof, root_hash)

    # Check if there is an embedded checkpoint in metadata
    has_checkpoint = False
    embedded_root = None
    checkpoint_record_idx = start_idx + 9
    if checkpoint_record_idx < len(records):
        checkpoint_rec = records[checkpoint_record_idx]
        if isinstance(checkpoint_rec.metadata, dict) and "merkle_root" in checkpoint_rec.metadata:
            has_checkpoint = True
            embedded_root = checkpoint_rec.metadata["merkle_root"]

    return JSONResponse(content={
        "record_index": record_index,
        "target_hash": target_hash,
        "block_hashes": block_hashes,
        "proof": proof,
        "root_hash": root_hash,
        "is_valid": is_valid,
        "has_checkpoint": has_checkpoint,
        "embedded_root": embedded_root,
        "checkpoint_id": checkpoint_id,
        "span": [start_idx, end_idx]
    })


# ── Live Telemetry & Phase 3 Mocks ────────────────────────────────────────────

@app.get("/api/stream")
async def stream_telemetry(request: Request):
    """Server-Sent Events endpoint streaming real MQTT data."""
    client_queue = asyncio.Queue(maxsize=100)
    sse_clients.add(client_queue)
    
    async def event_generator():
        try:
            # Yield the last known telemetry immediately if available
            if last_telemetry:
                yield f"data: {json.dumps(last_telemetry)}\n\n"
                
            while True:
                # Wait for new data from MQTT
                if await request.is_disconnected():
                    break
                data = await client_queue.get()
                yield f"data: {json.dumps(data)}\n\n"
        finally:
            sse_clients.discard(client_queue)
            
    return StreamingResponse(event_generator(), media_type="text/event-stream")

@app.post("/api/ota/trigger")
async def trigger_ota(request: Request):
    """Simulate Secure OTA firmware update push."""
    return JSONResponse(content={"status": "OTA Update Triggered Successfully", "version": "v1.2.0-crypto"})

@app.post("/api/webhooks/test")
async def test_webhook(request: Request):
    """Simulate sending webhook to external system."""
    return JSONResponse(content={"status": "Webhook test payload sent successfully to Enterprise channels"})



# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    """Entry point for the dashboard server."""
    uvicorn.run(
        "dashboard.app:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
    )


if __name__ == "__main__":
    main()
