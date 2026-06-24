# CryoNode: Tamper-Evident Blackbox (Enterprise C2)

An enterprise-grade, zero-trust IoT monitoring system designed for secure cold-chain logistics, medical transport, and high-value asset tracking. 

This project combines an embedded ESP32 hardware "Black Box" with a centralized Python/FastAPI Command & Control (C2) dashboard. It provides real-time telemetry streaming, a 3D digital twin, automated incident response (SMS webhooks), and mathematically provable cryptographic logs to guarantee that data has not been tampered with or spoofed.

---

## 🏗️ System Architecture

The architecture is divided into three primary layers: the Edge Hardware (ESP32), the Secure Transport Layer (HiveMQ), and the Command & Control Backend (FastAPI).

### 1. Edge Hardware (ESP32 "Black Box")
The physical device travels with the high-value asset. It monitors the environment and physical orientation using multiple sensors.
*   **Sensors**:
    *   **MPU6050 (IMU)**: Measures 3-axis vibration (g-force) and calculates Pitch & Roll to detect physical tampering, shaking, or bypass attempts.
    *   **DHT11**: Monitors internal temperature and humidity to ensure strict cold-chain compliance.
    *   **Magnetic Reed Switch**: Acts as a perimeter tripwire to detect if the physical lid has been opened.
    *   **NeoPixel LED**: Provides a physical, visual indication of the current Threat Level.
*   **Zero-Trust Cryptography**: 
    *   Instead of relying on basic API keys, the ESP32 utilizes **MbedTLS** to generate a unique **ECDSA Keypair (SECP256R1)** upon boot.
    *   Every single telemetry packet is hashed (SHA-256) and cryptographically signed on the silicon level before transmission.
*   **Offline Immutable Ledger**: 
    *   If the device loses Wi-Fi connection, or if an attacker jams the signal, the ESP32 writes critical tamper events to its offline **Non-Volatile Storage (NVS)**.
    *   These offline logs are chained together using cryptographic hashes, forming an immutable ledger that can be physically extracted and cryptographically verified post-incident.

### 2. Secure Transport Layer (HiveMQ Cloud)
*   **TLS/SSL Encryption**: Data is transmitted securely over **Port 8883** using an encrypted TLS tunnel to prevent packet sniffing.
*   **Event-Driven MQTT**: Replaced legacy HTTP polling with an event-driven `PubSubClient` architecture, ensuring split-second latency from the physical box to the cloud.

### 3. Command & Control Dashboard (Python/FastAPI)
The central intelligence hub hosted on the user's server or local machine.
*   **Asynchronous Processing**: Built on FastAPI with a background daemon thread (`paho-mqtt`) to ingest thousands of MQTT packets without blocking the UI.
*   **Automated Incident Webhooks**: When a critical threat is detected (Threat Score ≥ 50 or Door Breached), the backend instantly triggers the **Twilio API** to dispatch an automated SMS alert to security personnel.
*   **Real-Time Statistical Anomaly Engine**: Ingests rolling windows of telemetry, applying EWMA drift detection and Z-Score spike detection ($> 3.0\sigma$) to flag environmental and kinetic anomalies instantly.
*   **Sensor Cross-Validation & Plausibility Engine**: Checks physical state correlations (such as door-open state vs. temperature stability, and shock events vs. orientation changes) to catch hardware-level sensor spoofing or signal injection.
*   **Interactive SPA Frontend**: 
    *   **3D Digital Twin**: Uses **Three.js** (WebGL) to render a live 3D representation of the box. The twin accurately rotates in 3D space to match the physical box's IMU data, and its lid swings open when the physical Reed Switch is triggered.
    *   **Geospatial Tracking**: Uses **Leaflet.js** for real-time fleet mapping.
    *   **Forensic Verifier**: Allows users to drag-and-drop offline NVS JSON logs to mathematically verify the ECDSA signature chain and prove non-repudiation.
    *   **Merkle Tree Audit Tool**: Evaluates $O(\log n)$ cryptographic sub-proofs of individual records against hardware-anchored checkpoints, rendering sibling paths visually in ASCII.

---

## 🛡️ Advanced Core Engines

### 1. Merkle Tree Checkpointing & Partial Auditing
To support efficient audits without requiring full linear chain verification (an $O(n)$ operation), the ledger integrates periodic Merkle Tree checkpoints:
- **Periodic Checkpoints**: Every $N = 10$ records, a Merkle Tree root is computed over the block hashes and embedded in the 10th record's metadata.
- **$O(\log n)$ Auditing**: Users can request a sub-proof for any individual record index. The verifier returns the sibling hashes path, which is resolved to a root and validated against the NVS hardware-anchored checkpoint.
- **Circular Hashing Protection**: Hashing utilizes a clean canonical payload that filters out checkpoint parameters during hash computation, ensuring cryptographic chain verification remains robust and backward-compatible.

### 2. Statistical Anomaly Detection (EWMA / Z-Score)
To identify gradual thermal excursions and sudden shocks:
- **EWMA Drift Detector ($\alpha = 0.25$)**: Tracks the running exponentially smoothed average to flag slow temperature, humidity, or vibration drift. The vibration drift threshold is dynamically adapted (`3.0\text{ m/s}^2` for raw hardware telemetry, `0.5g` for simulation data) to prevent false positives from sensor noise.
- **Z-Score Spike Detector ($> 3.0\sigma$)**: Dynamically evaluates standard deviation across a rolling buffer of 30 readings to immediately flag sudden sensor anomalies.

### 3. Cross-Sensor Plausibility Engine
Ensures physical plausibility of environmental data to flag signal injection:
- **Thermal-Door Mismatch**: Flags if the door is open for $\ge 9$ seconds but no temperature change occurs. This is conditionally enforced only when the container temperature is actively cooled below $15^\circ\text{C}$, preventing false tamper alerts during room-temperature desk testing.
- **Kinetic Mismatch**: Flags critical shock events (vibration $> 15.0\text{ m/s}^2$ or $< 4.0\text{ m/s}^2$ for raw hardware; $> 2.5g$ for simulation data) that record zero orientation change (tilt/rotation).
- **Phantom Door Noise**: Detects rapid electrical toggling noise (transitions $\ge 3$ in 15 seconds) on the reed switch pin.


---

## 🚨 Threat Scoring Engine

The ESP32 processes raw sensor data into a standardized `0 - 100` Threat Score, which dictates the NeoPixel color and triggers C2 alerts:

| Condition | Threat Score | Physical NeoPixel | C2 UI Twin Color |
| :--- | :---: | :--- | :--- |
| **Door Breached (Lid Open)** | `100` | Purple | 🟣 Critical Purple |
| **Temp > 30°C** | `85` | Red | 🔴 Thermal Red |
| **Kinetic Tilt/Rotation** | `75` | Yellow | 🟡 Bypass Yellow |
| **Humidity > 80%** | `70` | Cyan | 🔵 Moisture High Cyan |
| **Humidity < 60%** | `65` | Blue | 🔵 Moisture Low Blue |
| **Shock / High Vibration** | `60` | Orange | 🟠 Shock Orange |
| **System Secure** | `0` | Green | 🟢 Secure Green |

---

## 🚀 Getting Started

### Prerequisites
1.  **Hardware**: ESP32 microcontroller, MPU6050, DHT11, Magnetic Reed Switch, WS2812B NeoPixel.
2.  **Software**: Python 3.9+, Arduino IDE (with `PubSubClient`, `WiFiClientSecure`, and MbedTLS libraries).
3.  **Cloud Accounts**:
    *   **HiveMQ Cloud**: Private serverless cluster (TLS Port 8883).
    *   **Twilio**: Account SID and Auth Token for SMS routing.

### Installation

**1. Hardware Flashing**
*   Open `main.txt` (or `.ino`) in the Arduino IDE.
*   Ensure your `WiFiClientSecure`, `PubSubClient`, and `mbedtls` libraries are installed.
*   Update your Wi-Fi SSID/Password and HiveMQ credentials.
*   Flash to the ESP32.

**2. Backend Setup**
```bash
# Navigate to the dashboard directory
cd tamper-evident-blackbox-main

# Install required dependencies
pip install fastapi uvicorn paho-mqtt requests jinja2

# Run the FastAPI Server
python -m dashboard.app
```

**3. Environment Configuration**
The dashboard will fall back to hardcoded defaults if environment variables aren't found, but for production, export your Twilio credentials in your terminal before running the server:
```powershell
$env:TWILIO_ACCOUNT_SID="your_sid"
$env:TWILIO_AUTH_TOKEN="your_token"
$env:TWILIO_PHONE_NUMBER="+1234567890"
$env:ADMIN_PHONE_NUMBER="+0987654321"
```

**4. Access the C2 Dashboard**
*   Open your browser and navigate to: `http://127.0.0.1:8000`
*   Click the **Digital Twin** tab to watch the 3D box sync to the physical hardware.

---

## 🛡️ Security Considerations
*   **Firmware Keys**: The ESP32 generates keys dynamically in memory. If power is lost, the old private key is destroyed forever, guaranteeing perfect forward secrecy for past transmissions.
*   **Thread Safety**: The Python backend utilizes `asyncio.Queue` bridged with `call_soon_threadsafe()` to safely shuttle MQTT packets from the background OS thread to the FastAPI WebSockets without race conditions.
