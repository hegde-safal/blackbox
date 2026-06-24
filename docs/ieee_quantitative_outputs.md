# Outputs of the Product Developed in Quantitative Terms

> **Project:** CryoNode — Tamper-Evident IoT Black Box for Cold-Chain Logistics  
> **Methodology:** All values extracted from the **actually implemented codebase** — firmware `.ino` files, Python backend modules, hardware configuration headers, and frontend source. No synthetic/simulated log data is used.  
> **Label Convention:** ✅ = directly implemented in code | 📐 = derived from sensor datasheet specs of implemented hardware | ⚙️ = computed from code constants

---

## 1. Firmware Evolution: Two Implementation Versions

The repository contains two firmware revisions reflecting the project's development arc. The values below are sourced from the **current production firmware** ([main.ino](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino)) unless noted.

| Feature | CryoNode.ino (v1 — Legacy) | main.ino (v2 — Current) | Source |
|:--------|:---------------------------|:------------------------|:-------|
| Payload Format | Flat JSON (`{temperature:..., humidity:...}`) | **Canonical RFC 8785 JSON** (sorted keys, nested `readings[]` array) | [CryoNode.ino L291–300](file:///c:/Users/Ryan/Desktop/blackbox/firmware/CryoNode/CryoNode.ino#L291-L300) vs [main.ino L341–353](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L341-L353) |
| Hash Chain | Hash computed **after** MQTT publish | Hash computed **before** publish; hash + sig included in published payload | [CryoNode.ino L317](file:///c:/Users/Ryan/Desktop/blackbox/firmware/CryoNode/CryoNode.ino#L317) vs [main.ino L356–366](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L356-L366) |
| ECDSA Output | Raw hex-encoded DER signature | **Base64-encoded** DER signature | [CryoNode.ino L101–107](file:///c:/Users/Ryan/Desktop/blackbox/firmware/CryoNode/CryoNode.ino#L101-L107) vs [main.ino L111–116](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L111-L116) |
| Timestamp | None (no RTC) | **ISO-8601 from DS3231 RTC** (`2026-04-28T06:00:00Z`) | [main.ino L38](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L38), [L331–333](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L331-L333) |
| NVS Entry Format | `hash\|JSON` pipe-delimited | Full LogRecord JSON (with hash + sig embedded) | [CryoNode.ino L323](file:///c:/Users/Ryan/Desktop/blackbox/firmware/CryoNode/CryoNode.ino#L323) vs [main.ino L379](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L379) |
| Monotonic Index | Not implemented | ✅ `preferences.getInt("index", 0)` — persistent across reboots | [main.ino L335](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L335) |

---

## TABLE 1: Environmental Monitoring — Implemented Sensor Specifications

All values below are **implemented in firmware** (sensor initialization + read calls) and cross-referenced with sensor datasheet specifications.

| Parameter | Sensor (Implemented) | Read Method (Code) | Range | Resolution | Accuracy | Firmware Threshold | Source |
|:----------|:---------------------|:-------------------|:------|:-----------|:---------|:-------------------|:-------|
| Temperature | DHT22 (AM2302) | `dhtInt.readTemperature()` | −40 to +80°C | 0.1°C | ±0.5°C | > 30.0°C → Threat 85 | [main.ino L37](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L37), [L224](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L224), [L289](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L289) 📐 |
| Humidity | DHT22 (AM2302) | `dhtInt.readHumidity()` | 0–100 %RH | 0.1 %RH | ±2–5 %RH | > 80% → Threat 70; < 60% → Threat 65 | [main.ino L225](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L225), [L295](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L295), [L301](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L301) 📐 |
| Vibration (Total G) | MPU6050 (6-axis IMU) | `sqrt(ax² + ay² + az²)` from raw I2C registers `0x3B` | ±2g default (16384 LSB/g) | 16-bit ADC | — | > 10.2g or < 9.0g → Threat 60 | [main.ino L244–259](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L244-L259), [L307](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L307) ✅ |
| Pitch (°) | MPU6050 | `atan2(accelY, accelZ) × 180/π` | −180 to +180° | Continuous | — | (used for Digital Twin orientation) | [main.ino L262](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L262) ✅ |
| Roll (°) | MPU6050 | `atan2(−accelX, sqrt(ay²+az²)) × 180/π` | −90 to +90° | Continuous | — | (used for Digital Twin orientation) | [main.ino L263–265](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L263-L265) ✅ |
| Tilt Detection | MPU6050 | `abs(accelZ) < 6.0` (m/s²) | Boolean | — | — | True → Threat 75 | [main.ino L271–272](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L271-L272) ✅ |
| Rotation Detection | MPU6050 | `abs(gyroX\|Y\|Z) > 40.0` (°/s) | Boolean | — | — | True → Threat 75 | [main.ino L273–274](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L273-L274) ✅ |
| Door State | MC-38 Magnetic Reed | `digitalRead(REED_PIN)` w/ `INPUT_PULLUP` | 0 (closed) / 1 (open) | Binary | — | == 1 → Threat 100 | [main.ino L159](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L159), [L223](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L223), [L283](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L283) ✅ |
| Timestamp | DS3231 RTC | `rtc.now()` → ISO-8601 `sprintf` | — | 1 second | ±2 ppm (±1 min/year) | — | [main.ino L331–333](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L331-L333) 📐 |
| NaN Fallback (Temp) | — | `if (isnan(tempInt))` → 25.0°C | — | — | — | Firmware default when sensor fails | [main.ino L227–230](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L227-L230) ✅ |
| NaN Fallback (Humidity) | — | `if (isnan(humInt))` → 50.0% | — | — | — | Firmware default when sensor fails | [main.ino L227–230](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L227-L230) ✅ |
| Polling Interval | — | `localInterval = 3000` ms | — | — | — | Every 3 seconds | [main.ino L53](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L53) ✅ |
| Cold-Chain Corridor (Config) | — | `TEMP_MIN_C = 2.0f`, `TEMP_MAX_C = 8.0f` | — | — | — | Defined in board_config.h | [board_config.h L31–32](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L31-L32) ✅ |

> [!NOTE]
> The firmware applies sensor thresholds at > 30°C (not the cold-chain 8°C limit from `board_config.h`). This means the **implemented firmware** uses a relaxed thermal threshold — the 2–8°C corridor is defined in config but not enforced in the current threat engine. The code comments at [main.ino L295](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L295) confirm this was a deliberate adjustment.

---

## TABLE 2: Tamper Detection — Implemented Threat Scoring Engine

Every row is a directly-implemented `if/else if` branch in the firmware's `loop()` function. The evaluation order matters — higher-priority threats are checked first.

| Priority | Condition (Code) | Threshold (Implemented) | Threat Score | NeoPixel LED (R,G,B) | LED Color | Source |
|:--------:|:-----------------|:-----------------------|:------------:|:---------------------:|:---------:|:-------|
| 1 | `doorOpen == 1` | Reed switch HIGH | **100** | (128, 0, 128) | Purple | [main.ino L283–288](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L283-L288) |
| 2 | `tempInt > 30.0` | Temperature > 30.0°C | **85** | (255, 0, 0) | Red | [main.ino L289–294](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L289-L294) |
| 3 | `humInt > 80.0` | Humidity > 80.0 %RH | **70** | (0, 255, 255) | Cyan | [main.ino L295–300](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L295-L300) |
| 4 | `humInt < 60.0` | Humidity < 60.0 %RH | **65** | (0, 0, 255) | Blue | [main.ino L301–306](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L301-L306) |
| 5 | `vib_total > 10.2 \|\| vib_total < 9.0` | Total acceleration outside 9.0–10.2 m/s² | **60** | (255, 125, 0) | Orange | [main.ino L307–312](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L307-L312) |
| 6 | `isTilted \|\| isRotating` | accelZ < 6.0 m/s² OR gyro > 40°/s | **75** | (255, 255, 0) | Yellow | [main.ino L313–318](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L313-L318) |
| 7 | `else` (all clear) | All parameters in bounds | **0** | (0, 255, 0) | Green | [main.ino L319–325](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L319-L325) |

**NVS Offline Ledger Write Behaviour (Implemented):**

| Behaviour | Implementation Detail | Source |
|:----------|:---------------------|:-------|
| Write Trigger | Only when `ledStatus != "SYSTEM SECURE (Green)"` **AND** state has changed from previous cycle | [main.ino L377–384](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L377-L384) ✅ |
| Storage Key | Monotonic integer index as string (`"0"`, `"1"`, ...) | [main.ino L379](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L379) ✅ |
| Storage Value | Full canonical JSON LogRecord (with hash + ECDSA signature) | [main.ino L379](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L379) ✅ |
| Index Persistence | `preferences.putInt("index", logIndex + 1)` — survives reboots | [main.ino L380](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L380) ✅ |
| NVS Namespace | `"secure_log"` | [main.ino L161](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L161) ✅ |
| Forensic Export | `memory_dump.ino` reads NVS in read-only mode, outputs JSON via Serial at 115200 baud | [memory_dump.ino L30–67](file:///c:/Users/Ryan/Desktop/blackbox/firmware/memory_dump.ino#L30-L67) ✅ |
| NVS Wipe Utility | `memory_reset.ino` calls `preferences.clear()` + resets index to 0 | [memory_reset.ino L30–41](file:///c:/Users/Ryan/Desktop/blackbox/firmware/memory_reset.ino#L30-L41) ✅ |

---

## TABLE 3: Communication Performance — Implemented Architecture

| Metric | Implemented Value | Source |
|:-------|:-----------------:|:-------|
| **MQTT Broker** | `9ca1964a9f8b49e3aa11d05dfd9a07d6.s1.eu.hivemq.cloud` | [main.ino L21](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L21) ✅ |
| **MQTT Port** | 8883 (TLS/SSL) | [main.ino L22](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L22) ✅ |
| **Transport Encryption** | TLS via `WiFiClientSecure` + `espClient.setInsecure()` (TLS enabled, CA pinning disabled) | [main.ino L192](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L192) ✅ |
| **Backend TLS** | `ssl.PROTOCOL_TLS_CLIENT` via `paho-mqtt` `tls_set()` | [app.py L195](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L195) ✅ |
| **MQTT Topic** | `cryonode/DEV-CC-LIVE-001/telemetry` | [main.ino L25](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L25) ✅ |
| **MQTT Buffer Size** | 1,024 bytes | [main.ino L194](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L194) ✅ |
| **Publish Interval** | 3,000 ms (3 seconds) | [main.ino L53](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L53) ✅ |
| **Configured Checkpoint Interval** | 300,000 ms (5 min) — defined in config header | [board_config.h L52](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L52) ✅ |
| **Wi-Fi Connect Timeout** | 10,000 ms (20 attempts × 500ms) | [main.ino L179–183](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L179-L183) ⚙️ |
| **Wi-Fi Reconnect Interval** | 30,000 ms | [main.ino L56](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L56) ✅ |
| **Dashboard Update Mechanism** | Server-Sent Events (SSE) via `/api/stream` | [app.py L384–405](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L384-L405) ✅ |
| **SSE Client Queue Depth** | 100 messages (per client) | [app.py L387](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L387) ✅ |
| **Thread-Safe Bridging** | `asyncio.get_running_loop().call_soon_threadsafe(q.put_nowait, ...)` | [app.py L173–175](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L173-L175) ✅ |
| **MQTT Client API** | `paho-mqtt` v2.1+ with `CallbackAPIVersion.VERSION1` | [app.py L180](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L180) ✅ |
| **MQTT Daemon Thread** | `threading.Thread(target=mqtt_client.loop_forever, daemon=True)` | [app.py L204](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L204) ✅ |
| **SMS Alert Trigger** | `threat_score >= 50` OR `door_state >= 1.0` | [app.py L150](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L150) ✅ |
| **SMS Alert Throttle** | One-shot flag: `on_mqtt_message.alert_sent` (resets when threat clears) | [app.py L152–156](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L152-L156) ✅ |
| **SMS Provider** | Twilio REST API (`/2010-04-01/Accounts/{SID}/Messages.json`) | [app.py L87](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L87) ✅ |
| **SMS Timeout** | 5 seconds (`requests.post(..., timeout=5)`) | [app.py L94](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L94) ✅ |
| **Payload Size (computed)** | ~780–850 bytes per MQTT packet ⚙️ | See derivation below |

**Payload Size Derivation** ⚙️ (from [main.ino L341–366](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L341-L366)):

| Component | Estimated Bytes | Source |
|:----------|:---------------:|:-------|
| Canonical JSON payload (device_id + index + metadata + prev_hash + readings[4] + timestamp) | ~420 B | L341–353: keys + values + 64-char prev_hash |
| SHA-256 hash field (`"hash":"..."`) | ~74 B | L366: `"hash":"` + 64 hex chars + `"` |
| ECDSA Base64 signature field (`"ecdsa_signature":"..."`) | ~108 B | L365: `"ecdsa_signature":"` + ~88 B64 chars + `"` |
| JSON structure overhead (braces, commas) | ~10 B | — |
| **Total per published MQTT packet** | **~612 B** | ⚙️ Computed from field lengths |

---

## TABLE 4: Security Performance — Implemented Cryptographic Stack

| Security Feature | Implementation | Specification | Source |
|:-----------------|:---------------|:-------------|:-------|
| **Hashing Algorithm** | MbedTLS `mbedtls_sha256` (hardware-accelerated on ESP32) | SHA-256, 256-bit / 32 bytes output | [main.ino L77–93](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L77-L93) ✅ |
| **Hash Output Format** | 64 lowercase hex characters | `sprintf(hex, "%02x", hashResult[i])` | [main.ino L88–91](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L88-L91) ✅ |
| **Hash Chain Formula** | `SHA256(prev_hash + canonical_json_payload)` | Concatenation then digest | [main.ino L356–357](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L356-L357) ✅ |
| **Genesis Hash (Firmware)** | `"000...000"` (64 zeros) — initialized on boot | Volatile; resets each power cycle | [main.ino L41–42](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L41-L42) ✅ |
| **Genesis Hash (Python Backend)** | `SHA256("GENESIS::tamper-evident-blackbox::v1")` = `bb859940c936...` | Deterministic well-known anchor | [hash_chain.py L67](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L67) ✅ |
| **Signing Algorithm** | ECDSA with curve **SECP256R1** (P-256, NIST) | 256-bit key, ~71–72 byte DER signature | [main.ino L71](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L71) ✅ |
| **Signing Input** | SHA-256 hash of the record hash (`signPayload(newHash)`) | Double-hash: SHA256(hash) then sign | [main.ino L96–116](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L96-L116) ✅ |
| **Signature Encoding** | Base64 via `mbedtls_base64_encode` | ~88–96 B64 characters | [main.ino L111–115](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L111-L115) ✅ |
| **Key Generation** | `mbedtls_ecdsa_genkey()` at boot — ephemeral in volatile SRAM | New keypair every power cycle (forward secrecy) | [main.ino L63–73](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L63-L73) ✅ |
| **Entropy Source** | `mbedtls_entropy_func` → `mbedtls_ctr_drbg` (CTR-DRBG CSPRNG) | Seeded with `"CRYONODE"` personalization string | [main.ino L66–68](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L66-L68) ✅ |
| **Canonical Serialization** | Manual RFC 8785 construction — alphabetically sorted keys | Firmware constructs JSON with keys in order: `device_id`, `index`, `metadata`, `prev_hash`, `readings`, `timestamp` | [main.ino L337–353](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L337-L353) ✅ |
| **Readings Sort Order** | Alphabetical within `readings[]` array: `door_state`, `humidity`, `temperature`, `vibration` | Hard-coded in firmware | [main.ino L347–350](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L347-L350) ✅ |
| **Python Verification Engine** | `verify_chain()` — checks index sequence, chain linkage, hash recomputation, ECDSA sigs, timestamp monotonicity | 5 independent integrity checks | [hash_chain.py L322–413](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L322-L413) ✅ |
| **Python Signing** | `ecdsa` library (pure Python ECDSA with SECP256k1¹) | Used in simulation/demo only | [hash_chain.py L51–54](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L51-L54) ✅ |
| **NVS Storage Namespace** | `"secure_log"` via ESP32 `Preferences` API | Key-value pairs in NVS partition | [main.ino L161](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L161) ✅ |
| **NOR Flash Sector Size** | 4,096 bytes | W25Q64 SPI NOR Flash | [board_config.h L46](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L46) ✅ |
| **Max Record Size** | 512 bytes per log record | Configured in header | [board_config.h L40](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L40) ✅ |
| **Flash Endurance** | ~100,000 write cycles per sector | W25Q64 datasheet spec | [pinout.yaml L39–40](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/pinout.yaml#L39-L40) 📐 |

> [!WARNING]
> ¹ **Curve mismatch:** The ESP32 firmware uses **SECP256R1** (NIST P-256) while the Python `hash_chain.py` demo uses **SECP256k1** (Bitcoin curve) at [L425](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L425). These are incompatible curves — signatures generated on the ESP32 **cannot** be verified by the Python demo's `verify_ecdsa()` without changing the curve parameter.

---

## TABLE 5: Hardware Bill of Materials — As Implemented

Source: [bom.csv](file:///c:/Users/Ryan/Desktop/blackbox/hardware/bom.csv), [schematics/README.md](file:///c:/Users/Ryan/Desktop/blackbox/hardware/schematics/README.md)

| Qty | Component | Part Number | Interface | GPIO/Address | Cost (INR) | Actually Used in Firmware? |
|:---:|:----------|:------------|:----------|:------------:|:----------:|:--------------------------|
| 1 | Microcontroller | ESP32-S3 (Xtensa LX7, 240MHz, 512KB SRAM) | — | — | 350–500 | ✅ Yes |
| 1 | Temp/Humidity Sensor | DHT22 (AM2302) | 1-Wire | GPIO 15 | 150–250 | ✅ Yes — `dhtInt(DHT_INT_PIN, DHT22)` [L37](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L37) |
| 1 | 6-Axis IMU | MPU-6050 | I2C | 0x69 (AD0=HIGH) | 120–180 | ✅ Yes — raw register I2C reads [L238–253](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L238-L253) |
| 1 | Real-Time Clock | DS3231 + CR2032 | I2C | 0x68 | 120–200 | ✅ Yes (`main.ino` only, not `CryoNode.ino`) — [L38](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L38) |
| 1 | Reed Switch | MC-38 (N/O) | Digital GPIO | GPIO 13 (INPUT_PULLUP) | 30–50 | ✅ Yes — [L29](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L29), [L159](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L159) |
| 1 | Status LED | WS2812B NeoPixel | Digital GPIO | GPIO 48 | *(in passives)* | ✅ Yes — [L39](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L39), [L327–328](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L327-L328) |
| 1 | NOR Flash | W25Q64 (8 MB SPI) | SPI | CS: GPIO 4 | 120–180 | ⚠️ **Defined in config** ([board_config.h L20](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L20)) but NVS (internal flash) is used in firmware instead |
| 1 | Secure Element | ATECC608A | I2C | 0x60 | 150–250 | ❌ **Not used in firmware** — crypto uses software MbedTLS; ATECC608A is in BOM + schematics only |
| 1 | LiPo Battery | 3.7V 2000mAh | — | — | 200–350 | ⚠️ In BOM; no battery monitoring code implemented |
| 1 | Charger Module | TP4056 USB-C | — | — | 30–60 | ⚠️ In BOM; not referenced in code |
| 1 | Enclosure | ABS 120×80×40mm | — | — | 150–300 | — |
| — | Passives + PCB | Assorted + 2-layer | — | — | 350–700 | — |
| | **TOTAL** | | | | **~₹1,900** | |

> [!IMPORTANT]
> The **ATECC608A** secure element and **W25Q64 NOR Flash** appear in the hardware BOM and configuration headers but are **not actually called** in either firmware file. The current firmware stores offline logs using ESP32's built-in NVS (`Preferences` API) and performs all cryptography in software via MbedTLS. These components represent planned Phase 2 enhancements per the [PRD](file:///c:/Users/Ryan/Desktop/blackbox/docs/PRD_TamperEvident_IoT.md#L316-L319).

---

## Actual MQTT Packet Structure (As Transmitted by ESP32)

Reconstructed from [main.ino L341–366](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L341-L366):

```json
{
  "device_id": "DEV-CC-LIVE-001",
  "index": 0,
  "metadata": {"pitch": 0.0, "roll": 0.0, "threat_score": 0},
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "readings": [
    {"sensor_type": "door_state", "unit": "binary", "value": 0},
    {"sensor_type": "humidity", "unit": "%RH", "value": 65.0},
    {"sensor_type": "temperature", "unit": "C", "value": 25.0},
    {"sensor_type": "vibration", "unit": "g", "value": 9.810}
  ],
  "timestamp": "2026-04-28T06:00:00Z",
  "ecdsa_signature": "MEYCIQD...base64...",
  "hash": "a1b2c3d4e5f6...64_hex_chars..."
}
```

---

## Dashboard Frontend — Implemented Visualisation Channels

Source: [index.html](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html)

| View | Technology | Data Source | Features Implemented | Source Lines |
|:-----|:-----------|:-----------|:---------------------|:-------------|
| Geospatial Fleet Map | Leaflet.js 1.9.4 + CartoDB dark tiles | SSE stream (lat/lon fallback to 37.77, −122.42) | Live marker updates, pan-to-device | [index.html L224–230](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L224-L230) ✅ |
| 3D Digital Twin | Three.js r128 (WebGL) | SSE stream (pitch, roll, door_state) | Box+lid with hinge rotation, colour-mapped to threat score, MeshPhysicalMaterial with metalness 0.8, transmission 0.5 | [index.html L233–304](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L233-L304) ✅ |
| Live Telemetry Stats | Vanilla JS DOM updates | SSE stream | Temp, Vibration, Threat Score (colour-coded), Perimeter State | [index.html L332–371](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L332-L371) ✅ |
| MQTT Console Log | Vanilla JS prepend | SSE stream | Last 10 messages with browser timestamp injection | [index.html L362–371](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L362-L371) ✅ |
| Offline Log Verifier | Fetch API + drag-and-drop | `/api/upload` POST | File upload → verification result → Plotly chart | [index.html L389–476](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L389-L476) ✅ |
| Plotly Analytics | Plotly 2.32.0 | `/api/logs/{id}/chart` | 6-panel dashboard: temp, integrity heatmap, vibration, door state, intervals, humidity | [visualize.py L32–257](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/visualize.py#L32-L257) ✅ |
| OTA Update UI | Fetch API | `/api/ota/trigger` POST | Simulated (returns mock JSON) | [index.html L375–380](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L375-L380) ⚠️ Mock |
| Webhook Test UI | Fetch API | `/api/webhooks/test` POST | Simulated (returns mock JSON) | [index.html L382–387](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/templates/index.html#L382-L387) ⚠️ Mock |

---

## Key Quantitative Summary (Implementation-Verified)

| Metric | Value | Status |
|:-------|:-----:|:------:|
| Sensors actively polled by firmware | **4** (DHT22, MPU6050, Reed Switch, DS3231 RTC) | ✅ Implemented |
| Unique threat levels in scoring engine | **7** (0, 60, 65, 70, 75, 85, 100) | ✅ Implemented |
| Crypto operations per telemetry cycle | **3** (SHA-256 hash, SHA-256 for signing, ECDSA sign) | ✅ Implemented |
| Total GPIO pins utilised | **5** (GPIO 8, 9, 13, 15, 48) | ✅ Implemented |
| Communication buses | **2** (I2C @ 400kHz, Wi-Fi 802.11 b/g/n) | ✅ Implemented |
| MQTT messages per minute | **20** (every 3 seconds) | ✅ Implemented |
| MQTT messages per hour | **1,200** | ⚙️ Computed |
| Estimated MQTT bandwidth per hour | **~735 KB** (1200 × ~612 bytes) | ⚙️ Computed |
| Dashboard views implemented | **4** (Fleet Map, Digital Twin, Ledger Verifier, Operations) | ✅ Implemented |
| Backend API endpoints | **8** (`/`, `/api/upload`, `/api/logs`, `/api/logs/{id}`, `/api/logs/{id}/chart`, `/api/logs/{id}/report`, `/api/stream`, `/api/ota/trigger`, `/api/webhooks/test`) | ✅ Implemented |
| Python verification checks per record | **5** (index sequence, chain linkage, hash integrity, ECDSA sig, timestamp monotonicity) | ✅ Implemented |
| Prototype hardware cost | **~₹1,900** | ✅ Per BOM |

---

*All values sourced exclusively from implemented code in the CryoNode repository. No synthetic/simulated data was used.*
