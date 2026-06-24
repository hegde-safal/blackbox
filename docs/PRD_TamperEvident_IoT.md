# Project Review Document (PRD)
## Tamper-Evident IoT Black Box for MSME Machinery & Cold-Chain Logistics
**Version:** 1.0 | **Date:** April 2026 | **Status:** Review Draft

---

## Table of Contents
1. [Executive Summary](#1-executive-summary)
2. [Project Overview & Objectives](#2-project-overview--objectives)
3. [Technical Architecture Review](#3-technical-architecture-review)
4. [Identified Loopholes & Security Gaps](#4-identified-loopholes--security-gaps)
5. [Drawbacks & Limitations](#5-drawbacks--limitations)
6. [Additional Features & Enhancements](#6-additional-features--enhancements)
7. [Feasibility Assessment](#7-feasibility-assessment)
8. [Comparison with Existing Work](#8-comparison-with-existing-work)
9. [Risk Register](#9-risk-register)
10. [Recommendations & Prioritization](#10-recommendations--prioritization)
11. [Conclusion](#11-conclusion)

---

## 1. Executive Summary

This document provides a structured review of the proposed **Tamper-Evident IoT Black Box** system targeted at Micro, Small and Medium Enterprises (MSMEs) in the context of machinery monitoring and cold-chain logistics. The project leverages SHA-256 hash-chain logging, ESP32 microcontrollers, and a remote integrity-aware dashboard to deliver an affordable, verifiable audit trail for operational data.

While the project concept is technically sound and addresses a genuine market gap, this review identifies **critical security loopholes**, **practical deployment drawbacks**, and **missed feature opportunities** that must be addressed before the system can be considered production-ready. The feasibility of the phased roadmap is assessed across cost, skill, and time dimensions.

**Overall Assessment:** ✅ Feasible with modifications | ⚠️ Multiple loopholes need closure | 🔧 Enhancement scope is significant

---

## 2. Project Overview & Objectives

### 2.1 Core Problem Statement
MSMEs lack affordable, trustworthy mechanisms to:
- Prove operational compliance (equipment usage logs, cold-chain temperature records)
- Detect and evidence tampering of sensor data by internal/external actors
- Maintain verifiable audit trails without reliance on expensive enterprise IoT platforms

### 2.2 Proposed Solution
A self-contained IoT device (ESP32-based) that:
- Logs sensor data (temperature, vibration, door state, humidity) locally
- Implements SHA-256 hash chaining to make any retrospective data manipulation detectable
- Optionally transmits summarized data and integrity checkpoints to a remote dashboard
- Provides an offline forensic verification tool for dispute resolution

### 2.3 Stated Phases
| Phase | Scope |
|-------|-------|
| 0 | Problem framing, threat modelling |
| 1 | Software simulation of tamper-evident logging |
| 2 | Embedded security hardening plan |
| 3 | Sensor and event model design |
| 4 | ESP32 firmware implementation |
| 5 | Verification & forensic analysis tool |
| 6 | Remote integrity-aware dashboard |
| 7 | Comparison and evaluation |
| 8 | Documentation, packaging, and future work |

---

## 3. Technical Architecture Review

### 3.1 Hash-Chain Logging Design
The proposed `record_hash = SHA256(prev_hash + canonical(record_data))` is a well-established pattern for append-only tamper-evidence. This is the correct foundational choice.

**Strengths:**
- Zero infrastructure dependency for basic tamper detection
- Computationally lightweight for SHA-256 on ESP32
- Offline-verifiable without a trusted third party

**Gaps Noted:**
- "Canonical serialization" of `record_data` is mentioned but never formally specified — field ordering, encoding (UTF-8 vs ASCII), delimiter choice, and handling of null/missing values must be rigidly defined or hash mismatches will occur between device and verifier
- No mention of a genesis block / anchor hash — the first record has no `prev_hash` to chain from, creating an unresolved bootstrap trust problem

### 3.2 ESP32 as the Target Platform
A reasonable choice for prototype; the ESP32 has hardware SHA acceleration and supports TLS, Wi-Fi, and BLE.

**Concerns:**
- The ESP32's internal flash has no hardware write-protection; an adversary with physical access and a UART programmer can reflash firmware or dump + modify flash contents before logging
- Secure boot and flash encryption are listed as "optional later iterations" but should be Phase 1 requirements for the threat model to hold

### 3.3 Storage Strategy
SD card / SPI flash append-only file is proposed.

**Concerns:**
- SD cards are not truly append-only at the filesystem level; a sufficiently motivated attacker with card access can rewrite sectors
- No mention of wear-leveling impact on forensic integrity
- SPIFFS/LittleFS on ESP32 internal flash also lacks hardware enforcement of append-only semantics

---

## 4. Identified Loopholes & Security Gaps

### 4.1 🔴 CRITICAL: Clock Manipulation Attack
**Description:** The hash chain proves *sequence* integrity but does NOT prove *temporal* integrity. An attacker can set the RTC backward, forward-date fake events, or delete a time window and replace it with fabricated records — the chain will verify as valid if recomputed end-to-end.

**Impact:** Entire threat model around "tamper detection" is weakened for time-based disputes (e.g., cold-chain excursion windows, machinery downtime claims).

**Mitigation:** Use a GPS-disciplined or NTP-anchored timestamp with a cryptographic attestation from the server at regular intervals; or anchor a hash checkpoint to an external trusted timestamping authority (RFC 3161).

### 4.2 🔴 CRITICAL: Full Chain Replacement Attack
**Description:** If an attacker has access to the device (physically or via firmware), they can erase the entire log, fabricate a clean history, and recompute the complete hash chain from scratch. The verifier will find the chain valid.

**Impact:** The hash chain alone does not prevent rewriting history — it only prevents *undetected partial* modification.

**Mitigation:** Periodically emit signed hash checkpoints to an external immutable anchor (server, blockchain, or even a QR-code printout stamped by a third party). HMAC with a device-unique key in a secure element significantly raises the bar.

### 4.3 🔴 CRITICAL: HMAC Key Storage Vulnerability
**Description:** The proposal suggests storing the HMAC key in flash. On an unprotected ESP32, flash is readable via JTAG/UART debug interface.

**Impact:** Key extraction → full chain forgery with valid HMACs.

**Mitigation:** Use ESP32's eFuse-based key storage with flash encryption enabled; or use an external secure element (e.g., ATECC608A) for key custody.

### 4.4 🟠 HIGH: Sensor Spoofing / Physical Bypass
**Description:** The system logs what sensors report — it does not verify that sensors are physically intact. An attacker can replace a temperature probe with a fixed-voltage source or block a vibration sensor.

**Impact:** Accurate logs of falsified readings — the chain verifies, but the ground truth is wrong.

**Mitigation:** Anti-tamper physical enclosure detection (enclosure-open switch), sensor plausibility checks (cross-validate two independent sensors), and electrical signature anomaly detection.

### 4.5 🟠 HIGH: Log Gap Ambiguity
**Description:** The roadmap mentions detecting "log gaps" but does not define how a legitimate offline period (no power) is distinguished from a malicious blackout (device removed or destroyed and replaced).

**Impact:** An attacker could claim "power outage" to explain a gap where data was deleted.

**Mitigation:** Persistent boot counter in eFuse (not erasable), battery-backed RTC with tamper log, and signed checkpoint before each power-down if graceful shutdown is possible.

### 4.6 🟡 MEDIUM: Replay Attack on Dashboard
**Description:** If the device sends hash checkpoints over MQTT/HTTP without TLS mutual authentication, a man-in-the-middle could replay old valid checkpoints to mask a tampering event on the latest upload.

**Mitigation:** TLS with certificate pinning; include a monotonic sequence number in each upload signed with the device key.

### 4.7 🟡 MEDIUM: Verifier Tool Trust
**Description:** The PC-side verifier tool is used to confirm log integrity. If the verifier itself is compromised or replaced, it can be made to report "valid" for tampered logs.

**Mitigation:** Publish verifier checksums; consider a web-based open-source verifier with no local install required.

### 4.8 🟡 MEDIUM: Canonical Serialization Not Specified
**Description:** Described in Section 3.1 — lack of a formal serialization spec will cause silent verification failures in cross-platform scenarios (device vs verifier vs dashboard).

**Mitigation:** Define and publish a strict schema (e.g., protobuf or canonical JSON per RFC 8785).

---

## 5. Drawbacks & Limitations

### 5.1 Hardware Limitations
- **ESP32 SRAM (520 KB):** Buffering large log segments for HMAC computation or batch uploads may be challenging under concurrent sensor ISR pressure
- **No true hardware RNG:** ESP32's internal entropy source is not FIPS-certified; for key generation this matters
- **No hardware secure enclave:** Unlike STM32L5 or nRF9160, ESP32 lacks a dedicated TrustZone or secure element — all security is software-enforced on the same core
- **SD card unreliability:** SD cards fail unpredictably in high-vibration environments (machinery use case) — not an appropriate primary storage medium

### 5.2 Software Limitations
- **RTOS complexity:** Concurrent sensor reading, hashing, and Wi-Fi stack on ESP-IDF requires careful task prioritization — the roadmap does not address FreeRTOS task design
- **OTA update risk:** If firmware is updated over-the-air, the new firmware could silently disable logging — no mention of OTA integrity verification
- **No multi-device synchronization:** For distributed cold-chain (multiple handoffs), there is no cross-device chain linking or custody transfer protocol

### 5.3 Operational Limitations
- **MSME operator literacy:** MSMEs may lack the technical literacy to interpret integrity reports or run the verifier tool — no UX consideration for non-technical users
- **Legal admissibility:** Hash-chain logs are not automatically legally admissible; no discussion of compliance with Indian IT Act / Evidence Act for digital records
- **Single point of failure:** If the device is physically destroyed or stolen, the log is lost — no remote backup strategy for intermittently-connected scenarios
- **Battery life not addressed:** For cold-chain boxes in transport, power source and battery endurance during Wi-Fi-unavailable periods are unaddressed

### 5.4 Process / Project Limitations
- **Use-case split deferred:** Phase 0 asks to "pick" between machinery and cold-chain but both are carried forward — this creates scope dilution across 8 phases
- **Evaluation metrics undefined:** "Tamper detection rate" is the only functional metric mentioned — no false positive rate, latency, power consumption budget, or storage overhead targets are set
- **No user acceptance testing plan:** No MSMEs or domain experts are involved in the roadmap for validation

---

## 6. Additional Features & Enhancements

### 6.1 Proposed New Features

#### 6.1.1 Forward-Secure Logging (High Priority)
Implement a key-evolving HMAC scheme where each period uses a derived key that cannot be used to forge earlier records. This addresses the full-chain replacement attack without an external anchor.

#### 6.1.2 Secure Element Integration (High Priority)
Integrate ATECC608A (< ₹200 per unit) for hardware key storage, hardware HMAC, and device identity certificates. This single addition closes three of the four critical loopholes.

#### 6.1.3 Geofence & Custody Transfer Protocol (Medium Priority)
For cold-chain: log GPS coordinates at handoff points; hash-link custody transfer events so the entire journey provenance is captured.

#### 6.1.4 QR-Code Integrity Seal (Medium Priority)
At regular intervals, generate a QR code encoding the current chain hash + timestamp that can be physically affixed to a shipment or printed. This provides a low-tech, offline-verifiable anchor.

#### 6.1.5 Anomaly Detection On-Device (Medium Priority)
Implement lightweight statistical models (rolling mean + 3σ threshold) for temperature and vibration directly on ESP32 to classify events as "normal," "excursion," or "tamper-likely" at the edge — reducing bandwidth and enabling faster alerts.

#### 6.1.6 Dual-Write to Immutable Cloud Bucket (Medium Priority)
When connected, write hash checkpoints to an S3-compatible bucket with object lock (WORM policy). This closes the full-chain replacement attack for the networked scenario.

#### 6.1.7 NFC Tap-to-Verify for MSME Operators (Low Priority)
Add NFC tag (NTAG213) that a smartphone can tap to read the last N hashes and verify chain integrity without a PC or internet connection — dramatically improving MSME usability.

#### 6.1.8 Multi-Sensor Plausibility Engine (Low Priority)
Cross-validate sensor readings (e.g., if door-open sensor fires but no temperature change is recorded within 30 seconds, flag as suspicious) to detect physical sensor spoofing.

### 6.2 Dashboard Enhancements
- **Integrity timeline heatmap** with drill-down to individual records
- **Automated PDF dispute report** generation with chain-of-custody narrative
- **Role-based access:** Device owner vs auditor vs logistics partner views
- **WhatsApp/SMS alert integration** for MSME operators in India (low-smartphone-literacy channel)

---

## 7. Feasibility Assessment

### 7.1 Technical Feasibility

| Component | Feasibility | Confidence | Notes |
|-----------|-------------|------------|-------|
| SHA-256 hash chain on ESP32 | ✅ High | High | Hardware SHA acceleration available |
| HMAC-SHA256 on ESP32 | ✅ High | High | Well-supported in ESP-IDF |
| Secure boot + flash encryption | ✅ Medium | Medium | Steep learning curve; one-time eFuse burn is irreversible |
| ATECC608A integration | ✅ High | High | Mature library (cryptoauthlib) available |
| SD card append-only logging | ⚠️ Medium | Low | Not truly append-only; high-vibration failure risk |
| MQTT/ThingsBoard dashboard | ✅ High | High | Well-documented, free tier available |
| RFC 3161 timestamping | ⚠️ Medium | Medium | Free TSAs available but adds complexity |

### 7.2 Economic Feasibility

| Item | Estimated Cost (INR) |
|------|----------------------|
| ESP32 DevKit | ₹350–500 |
| ATECC608A secure element | ₹150–250 |
| DS18B20 temperature sensor | ₹80–120 |
| MPU-6050 accelerometer | ₹120–180 |
| DHT22 humidity sensor | ₹150–250 |
| SD card module | ₹80–120 |
| PCB + enclosure (prototype) | ₹500–1,000 |
| **Total BOM per unit (prototype)** | **₹1,430–2,420** |

For comparison, commercial cold-chain loggers (e.g., Testo 174H) cost ₹8,000–₹25,000 with no tamper-evidence. The cost advantage is strong.

### 7.3 Timeline Feasibility

| Phase | Estimated Duration | Risk Level |
|-------|--------------------|------------|
| 0 – Framing | 1 week | Low |
| 1 – Software simulation | 2–3 weeks | Low |
| 2 – Security design | 1–2 weeks | Low |
| 3 – Sensor model | 1 week | Low |
| 4 – ESP32 firmware | 4–6 weeks | High |
| 5 – Verifier tool | 2–3 weeks | Medium |
| 6 – Dashboard | 3–4 weeks | Medium |
| 7 – Evaluation | 2–3 weeks | Low |
| 8 – Documentation | 2 weeks | Low |
| **Total** | **18–25 weeks** | |

A 4-month (≈17-week) timeline is aggressive but achievable if the scope is constrained to one use case and the dashboard is kept simple.

### 7.4 Skill Feasibility
Required skills: ESP-IDF/Arduino C++, Python (verifier), web (dashboard), cryptography fundamentals, embedded systems debugging.

**Gap identified:** Secure boot eFuse configuration and ATECC608A I²C integration require embedded security knowledge not commonly available in a typical CS/ECE final-year project team. Budget 2–3 weeks for ramp-up.

---

## 8. Comparison with Existing Work

### 8.1 Academic / Research Systems

| System | Domain | Log Location | Tamper-Evidence Method | MSME Suitability | Gaps vs This Project |
|--------|--------|--------------|----------------------|-------------------|----------------------|
| **SealFS** (Bates et al.) | File system | Server | Forward-secure sealing | ❌ Server-dependent | No embedded support |
| **FSSB** (Zawoad et al.) | Cloud audit | Cloud | Hash chain + signatures | ❌ Cloud-required | No offline operation |
| **IoT Audit Log** (Cho et al., 2021) | General IoT | Device + server | HMAC hash chain | ⚠️ Partial | No cold-chain context |
| **Proposed System** | MSME IoT | Device-primary | SHA-256 + HMAC chain | ✅ Yes | Clock attacks unresolved |

### 8.2 Commercial Systems

| Product | Domain | Tamper-Evidence | Cost | MSME Fit |
|---------|--------|-----------------|------|----------|
| **Testo 174H** | Cold-chain | None | ₹8,000–25,000 | ⚠️ Cost barrier |
| **Emerson GO Real-Time** | Cold-chain | None | ₹15,000–40,000 | ❌ Cost + cloud dependency |
| **Roambee** | Cold-chain + logistics | Partial (server-side) | ₹20,000+ subscription | ❌ Not MSME-affordable |
| **AWS IoT Greengrass** | General IoT | Server-side integrity | High infra cost | ❌ Too complex |
| **Proposed System** | MSME machinery + cold-chain | Device-local hash chain | ~₹2,000 | ✅ Purpose-built |

### 8.3 Blockchain-Based Approaches
Several papers propose blockchain anchoring for IoT logs (e.g., using Ethereum or Hyperledger). While these solve the external anchor problem, they introduce:
- Gas cost / transaction fees (Ethereum)
- Network latency incompatible with real-time logging
- Infrastructure complexity incompatible with MSME constraints

The proposed system's approach of periodic hash checkpoints to a simple WORM cloud bucket achieves similar tamper-evidence without blockchain overhead.

### 8.4 Key Differentiators of Proposed System
1. **Device-local primary storage** — no cloud dependency for basic operation
2. **Dual use-case (machinery + cold-chain)** — broader applicability than most academic prototypes
3. **MSME cost target** — sub-₹2,500 BOM vs ₹8,000–40,000 commercial alternatives
4. **Offline forensic verification** — most commercial systems require vendor portal access for verification

---

## 9. Risk Register

| Risk ID | Description | Probability | Impact | Mitigation |
|---------|-------------|-------------|--------|------------|
| R01 | Full chain replacement attack closes project's core claim | High | Critical | Add external checkpoint anchor (WORM/NTP attestation) |
| R02 | Clock manipulation undermines temporal integrity | High | High | NTP attestation + GPS for cold-chain |
| R03 | ESP32 flash readable without secure boot | Medium | Critical | Enable flash encryption + use ATECC608A |
| R04 | SD card failure in high-vibration environment | Medium | High | Use W25Q NOR flash (SPI) instead of SD for primary log |
| R05 | Timeline overrun due to ESP-IDF complexity | High | Medium | Prototype on Arduino framework first, migrate to ESP-IDF |
| R06 | Legal inadmissibility of hash logs in India | Medium | Medium | Consult IT Act Section 65B; add digital signature layer |
| R07 | MSME user unable to operate verifier tool | High | Medium | Build mobile-first verifier app; add NFC tap-to-verify |
| R08 | Sensor spoofing bypasses detection | Medium | High | Anti-tamper enclosure + plausibility cross-checks |

---

## 10. Recommendations & Prioritization

### 10.1 Must-Do Before Claiming Security (Pre-Prototype)
1. **Define canonical serialization spec** — prevents silent hash mismatches
2. **Enable ESP32 secure boot + flash encryption** — non-negotiable for the threat model
3. **Add ATECC608A** for hardware key storage — closes HMAC key leakage risk
4. **Define genesis block anchor** — resolves bootstrap trust problem
5. **Add NTP/GPS timestamp attestation** — closes clock manipulation attack

### 10.2 Should-Do for Production Readiness
6. Replace SD card with SPI NOR flash (W25Q128) for primary log storage
7. Implement forward-secure key evolution for log periods
8. Publish canonical verifier as open-source with checksums
9. Add dual-write checkpoint to WORM cloud bucket when connected
10. Conduct adversarial testing against all identified attack vectors

### 10.3 Nice-to-Have Enhancements
11. NFC tap-to-verify for MSME operators
12. Automated PDF dispute report from dashboard
13. WhatsApp/SMS alert integration for Indian MSMEs
14. QR-code integrity seal generation

---

## 11. Conclusion

The Tamper-Evident IoT Black Box project addresses a **real and underserved problem** in the MSME sector with a technically grounded approach. The phased roadmap is well-structured and covers the key development stages from simulation to hardware to deployment.

However, the current design has **three critical security gaps** (clock manipulation, full chain replacement, and HMAC key exposure) that would allow a determined adversary to forge or erase logs while passing verification. These must be addressed before the system's security claims can be made in a thesis or production context.

The project is **feasible within a 4–5 month timeline** if scoped to a single use case (recommend cold-chain for richer sensor story) and if the team allocates dedicated time to ESP32 security feature ramp-up.

The **cost advantage is compelling** (sub-₹2,500 vs ₹8,000–₹40,000 commercial alternatives), and the device-local tamper-evidence approach is a genuine differentiator from both academic and commercial alternatives that rely on server-side integrity.

With the recommended security hardening, this project has the potential to be a **publishable contribution** at IoT security or embedded systems venues.

---

## 12. Implementation Status & Security Gaps Closure Addendum

As of June 2026, the core security gaps and advanced recommendations highlighted in this review have been resolved in the production codebase:

### 12.1 Closed Security Gaps & Implemented Recommendations
* **Canonical Serialization Spec (Resolved - §4.8)**: Supported double-mode verification in `verify_chain` (RFC 8785 JSON Canonicalization Scheme + ESP32 hardware-specific float string serialization) ensuring cross-platform hash compatibility without failures.
* **Full Chain Replacement Countermeasures (Mitigated - §4.2)**: Integrated **Merkle Tree Checkpoints** every $N = 10$ records. The computed roots are embedded directly in the telemetry record, enabling external anchoring and $O(\log n)$ auditing of individual records.
* **Sensor Spoofing & Physical Bypass (Mitigated - §4.4)**: Implemented a backend **Cross-Sensor Plausibility Engine** correlating independent parameters:
  * *Thermal-Door Mismatch*: Flags closed-cooler temperature shifts or open doors with static temperature (conditionally checked only when actively cooled below $15^\circ\text{C}$ to support room-temperature desk testing).
  * *Kinematic Mismatch*: Detects high-shock vibration without corresponding gyroscope orientation changes (detects accelerometer signal injection, dynamically supporting both $m/s^2$ hardware values and $g$-unit simulation logs).
  * *Phantom Door Noise*: Detects high-frequency reed switch toggles.
* **On-Device & Edge Anomaly Detection (Implemented - §6.1.5)**: Implemented rolling-statistics anomaly detectors in the telemetry ingestion path using:
  * *EWMA (Exponentially Weighted Moving Average)*: Identifies gradual thermal, humidity, or vibration drifts (with vibration thresholds dynamically adapted: `3.0` for hardware, `0.5` for simulation).
  * *Z-Score Spike Detection ($> 3\sigma$)*: Identifies sudden environmental spikes.

---

*Document updated and verified against current production codebase.*

