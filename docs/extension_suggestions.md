# CryoNode — Algorithmic & Software Extension Suggestions

> **Context:** The current CryoNode implementation uses a purely threshold-based threat engine (`if/else` cascade in [main.ino L283–325](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L283-L325)) and a linear SHA-256 hash chain. Every detection opportunity beyond static thresholds is currently untapped. The suggestions below are ordered by effort and directly reference gaps between the [PRD](file:///c:/Users/Ryan/Desktop/blackbox/docs/PRD_TamperEvident_IoT.md) and the actual implementation.

---

## 🟢 Low-Effort, High-Novelty (Backend Python Only — No Firmware Changes)

### 1. Statistical Anomaly Detection (Z-Score / EWMA)

**The Gap:** The firmware threat engine at [main.ino L283–325](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L283-L325) is a simple `if/else` chain with hardcoded thresholds (e.g., `tempInt > 30.0`). The PRD explicitly calls for statistical anomaly detection at §6.1.5 but it is **not implemented**.

**The Idea:** Maintain a rolling window of recent telemetry in the backend and flag anomalies using:

- **EWMA (Exponentially Weighted Moving Average) drift detection** — detects *gradual* cold-chain failures that never cross 30°C but steadily climb (e.g., a failing compressor drifting from 3°C → 7°C over 2 hours).
- **Z-score spike detection** — flag any reading > 3σ from the running mean as anomalous, even if it's within the "safe" threshold range.

**Where it fits:** The backend at [app.py L116–178](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L116-L178) already receives every telemetry packet via MQTT and holds `last_telemetry` in memory. Adding a rolling statistics buffer is ~30 lines of Python in `on_mqtt_message`.

**Estimated effort:** ~30 lines of Python

**Academic keyword:** *"Statistical process control for cold-chain IoT"*

---

### 2. Sensor Cross-Validation / Plausibility Engine

**The Gap:** Called out in PRD §6.1.8 but **not implemented**. The backend already parses `temperature`, `humidity`, `vibration`, and `door_state` from every packet at [app.py L139–147](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L139-L147), but performs no cross-correlation between them.

**The Idea:** Add correlation rules that detect physically implausible sensor combinations:

| Rule | Condition | Implication |
|:-----|:----------|:------------|
| Thermal-door plausibility | Door opened but **no** temperature change within 30s | Possible sensor spoofing — reed switch may be bypassed while temp probe is fixed |
| Vibration-orientation mismatch | Vibration spike with **no** tilt/rotation from MPU6050 | Physical manipulation of the accelerometer signal or signal injection |
| Temp-humidity decorrelation | Temperature excursion with **no** corresponding humidity change | Possible probe replacement with a fixed-voltage source |
| Phantom door event | Door state toggles faster than physically possible (< 1s cycle) | Electrical noise or deliberate signal injection on GPIO 13 |

**Where it fits:** A small state machine in `on_mqtt_message` comparing current vs. previous readings. The `last_telemetry` variable ([app.py L170](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py#L170)) already stores the prior state.

**Estimated effort:** ~40 lines of Python

**Academic keyword:** *"Multi-sensor plausibility validation"*

**Security context:** Directly addresses the "Sensor Spoofing" attack vector at PRD §4.4.

---

### 3. Rate-of-Change (dT/dt) Monitoring

**The Gap:** The system only checks *absolute* temperature against a threshold. But a rapid temperature rise rate (e.g., +2°C/min) is far more alarming than a slow drift, and a slow drift that stays under 30°C is completely invisible to the current engine.

**The Idea:** Compute `ΔT/Δt` between consecutive MQTT packets (arriving every 3 seconds per [main.ino L53](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L53)). Add a new threat tier:

| Scenario | Rate | Current Detection | With dT/dt |
|:---------|:-----|:-------------------|:-----------|
| Door opened in warm warehouse | +5°C/min | Only if temp exceeds 30°C | ✅ Immediate alert |
| Refrigeration unit failure | +0.3°C/min sustained | Missed entirely if stays under 30°C | ✅ Detected after ~2 min of sustained ramp |
| Normal fluctuation | ±0.1°C/min | — | Ignored (below rate threshold) |

**Where it fits:** The backend already receives timestamped packets. Computing the rate is a single subtraction. Could introduce a new alert: `"RAPID THERMAL RAMP"` with its own threat score.

**Estimated effort:** ~15 lines of Python

**Academic keyword:** *"Temporal derivative monitoring for environmental IoT"*

---

### 4. Merkle Tree Periodic Checkpoints

**The Gap:** The current hash chain is strictly linear: `H_i = SHA256(H_{i-1} + payload)`. This means verifying any single record requires replaying the **entire chain from genesis** — O(n) time and storage.

**The Idea:** Periodically (every N records), compute a **Merkle root** over the last N records and emit it as a special checkpoint block. Benefits:

- **O(log n) partial verification** — a verifier can check any single record with just its Merkle proof (sibling hashes), without replaying the whole chain.
- **External anchoring** — the checkpoint hash can be published externally (email, tweet, QR code print) as a tamper-evident anchor that an attacker cannot retroactively forge.
- **Efficient dispute resolution** — in a logistics dispute, only the relevant subtree needs to be examined.

**Where it fits:** The `HashChain` class at [hash_chain.py L145–283](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L145-L283) already has the right abstraction. A `compute_merkle_root(records)` function would be called every N appends.

**Estimated effort:** ~50 lines of Python

**Academic keyword:** *"Merkle-tree augmented append-only ledger for IoT integrity"*

**Security context:** Partially addresses the **full chain replacement attack** from PRD §4.2 — if a Merkle root was published externally at time T, an attacker cannot rewrite history before T without also forging the external record.

---

## 🟡 Medium-Effort, Strong Academic Value

### 5. Forward-Secure Key Ratcheting

**The Gap:** The ECDSA key is ephemeral per boot ([main.ino L63–73](file:///c:/Users/Ryan/Desktop/blackbox/firmware/main.ino#L63-L73)) — good for forward secrecy across power cycles, but within a single boot session, the **same key signs every record**. If that key leaks mid-session (e.g., via a side-channel attack on the ESP32), all past signatures from that session are forgeable.

**The Idea:** Implement a **key ratchet** using HKDF (HMAC-based Key Derivation Function):

```
epoch_0: K₀ = genkey()          → sign records 0..N-1
epoch_1: K₁ = HKDF(K₀, "epoch1") → sign records N..2N-1; securely erase K₀
epoch_2: K₂ = HKDF(K₁, "epoch2") → sign records 2N..3N-1; securely erase K₁
...
```

Once an epoch passes, the old private key is erased from RAM. Even if an attacker extracts the *current* key, they can forge *future* records but **not past ones** — the mathematical one-wayness of HKDF prevents backward key derivation.

**Where it fits:**
- **Firmware:** Add an `mbedtls_hkdf` call every N iterations in `loop()`. ESP32's MbedTLS library already includes HKDF — no new dependencies.
- **Backend:** Extend `verify_chain()` at [hash_chain.py L322–413](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/core/hash_chain.py#L322-L413) to accept a sequence of public keys with epoch boundaries.

**Estimated effort:** ~80 lines (firmware) + ~40 lines (Python)

**Academic keyword:** *"Forward-secure logging on resource-constrained IoT devices"*

> [!NOTE]
> This is **genuine algorithmic novelty** — very few IoT projects implement forward-secure logging on a microcontroller. It's a publishable contribution on its own.

---

### 6. QR Code Integrity Seal Generation

**The Gap:** The PRD suggests this at §6.1.4 but it is **not implemented**. The dashboard already exposes the chain head hash via the API.

**The Idea:** Add a `/api/qr/{device_id}` endpoint that generates a QR code image containing:

```
CRYONODE|DEV-CC-LIVE-001|2026-04-28T14:30:00Z|<chain_head_hash>
```

**Use case:** A logistics worker prints this QR code and physically attaches it to a shipment crate at the point of dispatch. At the receiving end, anyone can scan the QR code with a phone, visit a verification URL, and compare the embedded chain head against the actual chain head in the system. If they match, no records were added, removed, or modified after the seal was created.

**Where it fits:** Python `qrcode` library + a new FastAPI route in [app.py](file:///c:/Users/Ryan/Desktop/blackbox/dashboard/app.py). The chain head is already computed during verification.

**Estimated effort:** ~30 lines of Python + 1 new dependency (`qrcode`)

**Academic keyword:** *"Physical-digital integrity bridging for supply chain"*

---

### 7. CUSUM (Cumulative Sum) Change-Point Detection

**The Gap:** The threshold engine misses all subtle, sustained environmental changes. A compressor degrading 0.05°C per reading for 100 readings represents a 5°C total drift — well into danger territory — but never triggers a single threshold alert.

**The Idea:** Implement a Page's CUSUM algorithm — a classical statistical process control technique:

```
S_n = max(0, S_{n-1} + (x_n - μ₀ - k))
```

Where:
- `x_n` = current temperature reading
- `μ₀` = target temperature (e.g., 4°C for cold-chain)
- `k` = allowance parameter (half the minimum shift to detect)
- Alert when `S_n > h` (decision threshold)

**Key advantage over threshold detection:** CUSUM accumulates small deviations over time. A series of individually-innocent readings (e.g., 4.1, 4.15, 4.2, 4.25...) will eventually trigger the alarm, while the threshold engine (`> 30°C`) remains silent.

**Where it fits:** Can run either:
- **On ESP32** (it's just addition and comparison — no floating-point complexity)
- **In the Python backend** against the SSE stream in `on_mqtt_message`

**Estimated effort:** ~25 lines (either platform)

**Academic keyword:** *"CUSUM-based change-point detection for IoT environmental monitoring"*

---

## 🔴 Designed but Low ROI for Current Scope

These are present in the hardware BOM or PRD but would require significant effort for marginal gain:

| Feature | Blocker | Why Not Worth It |
|:--------|:--------|:-----------------|
| ATECC608A hardware crypto | Listed in [bom.csv](file:///c:/Users/Ryan/Desktop/blackbox/hardware/bom.csv) L3 but no I2C driver code exists | Needs key provisioning workflow, custom I2C register reads, and trust-on-first-use protocol. Software MbedTLS already works. |
| W25Q64 NOR Flash logging | Defined in [board_config.h L43–48](file:///c:/Users/Ryan/Desktop/blackbox/hardware/config/board_config.h#L43-L48) but NVS is used instead | Needs SPI driver, sector-level wear leveling, and circular buffer management. NVS works fine for prototype volumes. |
| GPS geofencing | Not in current wiring or BOM | Requires new hardware (GPS module), antenna, and satellite acquisition code. |
| Blockchain anchoring | PRD §6.3 mentions this | External dependency on a blockchain network; over-engineering for a prototype. Merkle checkpoints (suggestion #4) provide 80% of the benefit. |

---

## Recommended Implementation Priority

If the goal is to strengthen the **IEEE report's algorithmic contribution**, these three together provide maximum academic value for minimum effort:

| Priority | Feature | LOC | Where | Academic Keyword |
|:--------:|:--------|:---:|:------|:-----------------|
| **1** | EWMA anomaly detection | ~30 | `app.py` | Statistical process control |
| **2** | Sensor cross-validation | ~40 | `app.py` | Multi-sensor plausibility |
| **3** | Merkle tree checkpoints | ~50 | `hash_chain.py` | Efficient partial verification |

These three additions transform the project from *"we used SHA-256 and ECDSA"* into *"we implemented a multi-layered integrity and anomaly detection framework with statistical process control, cross-sensor validation, and Merkle-tree augmented verification"* — a significantly stronger contribution statement.

---

*All suggestions reference actual implemented code and verified gaps in the CryoNode repository.*
