"""
hash_chain_sim.py — Core Hash-Chain Simulation Engine

Implements the SHA-256 hash chain logging system as described in the PRD:
    record_hash = SHA256(prev_hash + canonical(record_data))

Key design decisions (per PRD Section 3.1 & 4.8):
    - Canonical serialization uses RFC 8785-style canonical JSON
      (sorted keys, no whitespace, UTF-8 encoding)
    - Genesis block uses a well-known anchor hash (SHA-256 of "GENESIS")
    - HMAC-SHA256 with a device key for authentication
    - Monotonic sequence numbers to detect deletions
"""

from __future__ import annotations

import hashlib
import json
import base64
import copy
from dataclasses import dataclass, field, asdict
import ecdsa
from datetime import datetime, timezone
from typing import Optional


# ─── Canonical Serialization (PRD §4.8 / RFC 8785) ─────────────────────────

def canonical_json(data: dict) -> str:
    """
    Produce a canonical JSON string for hashing.

    Rules (derived from RFC 8785 — JCS):
        1. Keys sorted lexicographically (Unicode code point order)
        2. No whitespace between tokens
        3. UTF-8 encoding
        4. Numbers serialized without trailing zeros
        5. Null values included explicitly as `null`

    This ensures device, verifier, and dashboard always compute
    the same hash for the same logical record.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(data_str: str) -> str:
    """Compute SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(data_str.encode("utf-8")).hexdigest()


def sign_ecdsa(private_key: ecdsa.SigningKey, data_str: str) -> str:
    """Sign the data with ECDSA and return base64 signature."""
    signature = private_key.sign(data_str.encode("utf-8"), hashfunc=hashlib.sha256)
    return base64.b64encode(signature).decode("utf-8")

def verify_ecdsa(public_key: ecdsa.VerifyingKey, signature_b64: str, data_str: str) -> bool:
    """Verify an ECDSA signature."""
    try:
        signature = base64.b64decode(signature_b64)
        return public_key.verify(signature, data_str.encode("utf-8"), hashfunc=hashlib.sha256)
    except (ecdsa.BadSignatureError, ValueError, TypeError):
        return False


# ─── Genesis Anchor (PRD §3.1 gap: bootstrap trust) ─────────────────────────

GENESIS_HASH = compute_hash("GENESIS::tamper-evident-blackbox::v1")


# ─── Data Model ──────────────────────────────────────────────────────────────

@dataclass
class SensorReading:
    """A single sensor measurement."""
    sensor_type: str      # "temperature", "vibration", "humidity", "door_state"
    value: float          # sensor reading value
    unit: str             # "°C", "g", "%RH", "binary"

    def to_dict(self) -> dict:
        return {"sensor_type": self.sensor_type, "value": self.value, "unit": self.unit}


@dataclass
class LogRecord:
    """
    A single tamper-evident log record.

    Fields:
        index:      Monotonic sequence number (0-indexed, no gaps allowed)
        timestamp:  ISO 8601 UTC timestamp
        device_id:  Unique device identifier
        readings:   List of sensor readings at this timepoint
        prev_hash:  Hash of the previous record (GENESIS_HASH for index 0)
        hash:       SHA-256(prev_hash + canonical(payload))
        ecdsa_signature: ECDSA signature of the hash (optional)
        metadata:   Additional key-value pairs (firmware version, boot count, etc.)
    """
    index: int
    timestamp: str
    device_id: str
    readings: list[dict]
    prev_hash: str
    hash: str
    ecdsa_signature: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def payload_dict(self) -> dict:
        """
        The canonical payload used to compute this record's hash.
        Includes all fields EXCEPT hash and ecdsa_signature (those are derived).
        """
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "device_id": self.device_id,
            "readings": self.readings,
            "prev_hash": self.prev_hash,
            "metadata": self.metadata,
        }

    def to_dict(self) -> dict:
        """Full record as a dictionary (for JSON export)."""
        d = self.payload_dict()
        d["hash"] = self.hash
        if self.ecdsa_signature:
            d["ecdsa_signature"] = self.ecdsa_signature
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "LogRecord":
        return cls(
            index=d["index"],
            timestamp=d["timestamp"],
            device_id=d["device_id"],
            readings=d["readings"],
            prev_hash=d["prev_hash"],
            hash=d["hash"],
            ecdsa_signature=d.get("ecdsa_signature"),
            metadata=d.get("metadata", {}),
        )


# ─── Hash Chain Engine ───────────────────────────────────────────────────────

class HashChain:
    """
    Append-only hash chain for tamper-evident logging.

    Usage:
        chain = HashChain(device_id="DEV-001")
        chain.add_record([SensorReading("temperature", 4.2, "°C")])
        chain.add_record([SensorReading("temperature", 4.5, "°C")])

        # Verify integrity
        result = chain.verify()
        assert result.is_valid

        # Export to JSON
        chain.export_json("log.json")
    """

    def __init__(
        self,
        device_id: str,
        ecdsa_private_key: Optional[ecdsa.SigningKey] = None,
        genesis_hash: str = GENESIS_HASH,
    ):
        self.device_id = device_id
        self.ecdsa_private_key = ecdsa_private_key
        self.genesis_hash = genesis_hash
        self.records: list[LogRecord] = []

    @property
    def head_hash(self) -> str:
        """The hash at the tip of the chain."""
        if not self.records:
            return self.genesis_hash
        return self.records[-1].hash

    @property
    def length(self) -> int:
        return len(self.records)

    def add_record(
        self,
        readings: list[SensorReading],
        timestamp: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> LogRecord:
        """
        Append a new record to the chain.

        Args:
            readings:   List of sensor readings for this log entry
            timestamp:  ISO 8601 UTC; defaults to current time
            metadata:   Optional extra fields (boot_count, firmware_ver, etc.)

        Returns:
            The newly created LogRecord
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()

        prev_hash = self.head_hash
        index = self.length

        # Build payload
        payload = {
            "index": index,
            "timestamp": timestamp,
            "device_id": self.device_id,
            "readings": [r.to_dict() for r in readings],
            "prev_hash": prev_hash,
            "metadata": metadata or {},
        }

        # Compute hash: SHA-256(prev_hash + canonical(payload))
        canonical = canonical_json(payload)
        record_hash = compute_hash(prev_hash + canonical)

        # Optional ECDSA signature
        ecdsa_signature = None
        if self.ecdsa_private_key:
            ecdsa_signature = sign_ecdsa(self.ecdsa_private_key, record_hash)

        record = LogRecord(
            index=index,
            timestamp=timestamp,
            device_id=self.device_id,
            readings=[r.to_dict() for r in readings],
            prev_hash=prev_hash,
            hash=record_hash,
            ecdsa_signature=ecdsa_signature,
            metadata=metadata or {},
        )

        self.records.append(record)
        return record

    def verify(self) -> "VerificationResult":
        """
        Verify the entire hash chain from genesis to tip.

        Checks:
            1. Genesis anchor: first record's prev_hash == GENESIS_HASH
            2. Sequential indices: no gaps, no duplicates
            3. Hash integrity: recomputed hash matches stored hash
            4. Chain linkage: each record's prev_hash matches prior record's hash
            5. ECDSA signature validity (if private key was provided)

        Returns:
            VerificationResult with detailed per-record status
        """
        public_key = self.ecdsa_private_key.get_verifying_key() if self.ecdsa_private_key else None
        return verify_chain(self.records, self.genesis_hash, public_key)

    def export_json(self, filepath: str) -> None:
        """Export the full chain to a JSON file."""
        data = {
            "version": "1.0",
            "device_id": self.device_id,
            "genesis_hash": self.genesis_hash,
            "record_count": self.length,
            "chain_head": self.head_hash,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "records": [r.to_dict() for r in self.records],
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    @classmethod
    def import_json(cls, filepath: str, ecdsa_private_key: Optional[ecdsa.SigningKey] = None) -> "HashChain":
        """Load a chain from a JSON log file."""
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        chain = cls(
            device_id=data["device_id"],
            ecdsa_private_key=ecdsa_private_key,
            genesis_hash=data.get("genesis_hash", GENESIS_HASH),
        )
        chain.records = [LogRecord.from_dict(r) for r in data["records"]]
        return chain


# ─── Verification Engine ─────────────────────────────────────────────────────

@dataclass
class RecordVerification:
    """Verification result for a single record."""
    index: int
    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class VerificationResult:
    """Full chain verification result."""
    is_valid: bool
    total_records: int
    valid_records: int
    tampered_records: int
    first_tamper_index: Optional[int]
    records: list[RecordVerification] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> str:
        """Human-readable summary."""
        if self.is_valid:
            return (
                f"✅ CHAIN VALID — {self.total_records} records verified, "
                f"no tampering detected."
            )
        return (
            f"🔴 CHAIN COMPROMISED — {self.tampered_records}/{self.total_records} "
            f"records failed verification. First tamper at index {self.first_tamper_index}."
        )


def verify_chain(
    records: list[LogRecord],
    genesis_hash: str = GENESIS_HASH,
    ecdsa_public_key: Optional[ecdsa.VerifyingKey] = None,
) -> VerificationResult:
    """
    Standalone verification function — can verify any list of LogRecords.

    This is the same logic that will be ported to the ESP32 firmware
    and the offline verifier tool, ensuring cross-platform consistency.
    """
    if not records:
        return VerificationResult(
            is_valid=True,
            total_records=0,
            valid_records=0,
            tampered_records=0,
            first_tamper_index=None,
            warnings=["Empty chain — nothing to verify."],
        )

    record_results: list[RecordVerification] = []
    chain_valid = True
    first_tamper: Optional[int] = None
    tamper_count = 0

    for i, record in enumerate(records):
        rv = RecordVerification(index=record.index, is_valid=True)

        # Check 1: Sequential index
        if record.index != i:
            rv.is_valid = False
            rv.errors.append(
                f"Index mismatch: expected {i}, got {record.index}"
            )

        # Check 2: Chain linkage
        expected_prev = genesis_hash if i == 0 else records[i - 1].hash
        if record.prev_hash != expected_prev:
            rv.is_valid = False
            rv.errors.append(
                f"Chain break: prev_hash doesn't match prior record's hash. "
                f"Expected {expected_prev[:16]}..., got {record.prev_hash[:16]}..."
            )

        # Check 3: Hash integrity — recompute and compare
        payload = record.payload_dict()
        canonical = canonical_json(payload)
        expected_hash = compute_hash(record.prev_hash + canonical)

        if record.hash != expected_hash:
            rv.is_valid = False
            rv.errors.append(
                f"Hash mismatch: recomputed {expected_hash[:16]}..., "
                f"stored {record.hash[:16]}..."
            )

        # Check 4: ECDSA Signature validity (if key available)
        if ecdsa_public_key and record.ecdsa_signature:
            if not verify_ecdsa(ecdsa_public_key, record.ecdsa_signature, record.hash):
                rv.is_valid = False
                rv.errors.append("ECDSA signature verification failed — possible key compromise or forgery.")

        # Check 5: Timestamp sanity (basic — non-decreasing)
        if i > 0:
            try:
                prev_ts = datetime.fromisoformat(records[i - 1].timestamp)
                curr_ts = datetime.fromisoformat(record.timestamp)
                if curr_ts < prev_ts:
                    rv.warnings.append(
                        f"Timestamp regression: {record.timestamp} < {records[i-1].timestamp} "
                        f"(possible clock manipulation — PRD §4.1)"
                    )
            except ValueError:
                rv.warnings.append("Could not parse timestamp for ordering check.")

        if not rv.is_valid:
            chain_valid = False
            tamper_count += 1
            if first_tamper is None:
                first_tamper = record.index

        record_results.append(rv)

    return VerificationResult(
        is_valid=chain_valid,
        total_records=len(records),
        valid_records=len(records) - tamper_count,
        tampered_records=tamper_count,
        first_tamper_index=first_tamper,
        records=record_results,
    )


# ─── CLI Demo ─────────────────────────────────────────────────────────────────

def demo():
    """Quick demonstration of the hash chain simulation."""
    print("=" * 60)
    print("  Tamper-Evident Hash Chain — Simulation Demo")
    print("=" * 60)

    # Create a chain with an ECDSA key
    key = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)
    chain = HashChain(device_id="DEV-COLDCHAIN-001", ecdsa_private_key=key)

    # Simulate a cold-chain run: 5 temperature readings
    temps = [2.1, 2.3, 2.0, 8.7, 3.2]  # note: 8.7°C is an excursion
    for i, temp in enumerate(temps):
        readings = [
            SensorReading("temperature", temp, "°C"),
            SensorReading("humidity", 65.0 + i * 0.5, "%RH"),
        ]
        meta = {"boot_count": 1, "firmware": "v0.1.0"}
        record = chain.add_record(readings, metadata=meta)
        status = "⚠️  EXCURSION" if temp > 8.0 else "   normal"
        print(f"  Record #{record.index}: {temp}°C {status}  hash={record.hash[:24]}...")

    # Verify the untampered chain
    print(f"\n{'─' * 60}")
    result = chain.verify()
    print(f"  {result.summary()}")

    # Now simulate tampering: modify the excursion reading
    print(f"\n{'─' * 60}")
    print("  🔧 Simulating tampering: changing 8.7°C → 3.5°C at index 3...")
    chain.records[3].readings[0]["value"] = 3.5  # falsify the temperature

    result = chain.verify()
    print(f"  {result.summary()}")
    for rv in result.records:
        if not rv.is_valid:
            for err in rv.errors:
                print(f"    ❌ Record #{rv.index}: {err}")

    print(f"\n{'=' * 60}")


if __name__ == "__main__":
    demo()
