"""
verify.py — Offline Forensic Verification Tool

Loads a JSON log file exported from the IoT black box and performs
comprehensive hash-chain integrity verification.

This is the core dispute-resolution tool described in PRD Phase 5:
    - Verifies hash chain from genesis to tip
    - Checks sequential indices (no gaps, no duplicates)
    - Validates HMAC tags (if key is provided)
    - Flags timestamp regressions (clock manipulation indicator)
    - Detects log gaps and anomalous patterns
    - Outputs a structured integrity report

Usage:
    uv run python -m verifier.verify simulation/sample_logs/normal_run.json
    uv run python -m verifier.verify simulation/sample_logs/tampered_run.json --verbose
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
import ecdsa

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dashboard.core.hash_chain import (
    HashChain,
    LogRecord,
    VerificationResult,
    verify_chain,
    GENESIS_HASH,
)

console = Console()


def load_log(filepath: str) -> tuple[list[LogRecord], dict]:
    """Load a log file and parse records."""
    path = Path(filepath)
    if not path.exists():
        console.print(f"[red]Error: File not found: {filepath}[/red]")
        sys.exit(1)

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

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


def analyze_timestamps(records: list[LogRecord]) -> dict:
    """Analyze timestamp patterns for anomalies."""
    if len(records) < 2:
        return {"status": "insufficient_data", "issues": []}

    issues = []
    intervals = []

    for i in range(1, len(records)):
        try:
            t0 = datetime.fromisoformat(records[i - 1].timestamp)
            t1 = datetime.fromisoformat(records[i].timestamp)
            delta = (t1 - t0).total_seconds()
            intervals.append(delta)

            if delta < 0:
                issues.append({
                    "type": "timestamp_regression",
                    "severity": "critical",
                    "index": i,
                    "detail": f"Time went backward by {abs(delta):.1f}s "
                              f"({records[i-1].timestamp} → {records[i].timestamp})",
                })
            elif delta == 0:
                issues.append({
                    "type": "duplicate_timestamp",
                    "severity": "warning",
                    "index": i,
                    "detail": f"Same timestamp as previous record: {records[i].timestamp}",
                })
            elif delta > 1800:  # >30 min gap
                issues.append({
                    "type": "large_gap",
                    "severity": "warning",
                    "index": i,
                    "detail": f"Gap of {delta/60:.1f} minutes between records "
                              f"{i-1} and {i}",
                })
        except ValueError:
            issues.append({
                "type": "invalid_timestamp",
                "severity": "error",
                "index": i,
                "detail": f"Could not parse timestamp: {records[i].timestamp}",
            })

    avg_interval = sum(intervals) / len(intervals) if intervals else 0
    min_interval = min(intervals) if intervals else 0
    max_interval = max(intervals) if intervals else 0

    return {
        "status": "analyzed",
        "total_span_hours": sum(intervals) / 3600 if intervals else 0,
        "avg_interval_sec": round(avg_interval, 1),
        "min_interval_sec": round(min_interval, 1),
        "max_interval_sec": round(max_interval, 1),
        "issues": issues,
    }


def analyze_sensor_data(records: list[LogRecord]) -> dict:
    """Analyze sensor readings for anomalies (plausibility checks)."""
    issues = []
    temp_values = []
    humidity_values = []
    vibration_values = []
    door_events = []
    battery_values = []
    boot_counts = []
    total_threat_score = 0

    for record in records:
        for reading in record.readings:
            sensor = reading.get("sensor_type", "")
            val = reading.get("value", 0)
            record_threat = 0

            if sensor == "temperature":
                temp_values.append((record.index, val))

                # Cold-chain thresholds
                if val > 8.0:
                    record_threat += 30
                    if val > 35.0:
                        record_threat += 20
                    issues.append({
                        "type": "temperature_excursion",
                        "severity": "critical",
                        "index": record.index,
                        "detail": f"Temperature {val}°C exceeds 8°C cold-chain threshold",
                    })
                elif val < 0.0:
                    record_threat += 10
                    issues.append({
                        "type": "freezing_risk",
                        "severity": "warning",
                        "index": record.index,
                        "detail": f"Temperature {val}°C below freezing point",
                    })

            elif sensor == "humidity":
                humidity_values.append((record.index, val))

            elif sensor == "vibration":
                vibration_values.append((record.index, val))
                # Shock detection threshold (PRD §4.4)
                if val > 2.5:
                    record_threat += 40
                    if val > 15.0:
                        record_threat += 20
                    issues.append({
                        "type": "shock_event",
                        "severity": "critical",
                        "index": record.index,
                        "detail": f"Shock detected: {val:.3f}g exceeds 2.5g threshold",
                    })
                elif val > 1.0:
                    record_threat += 15
                    issues.append({
                        "type": "high_vibration",
                        "severity": "warning",
                        "index": record.index,
                        "detail": f"High vibration: {val:.3f}g (possible rough handling)",
                    })

            elif sensor == "door_state":
                if val >= 1.0:
                    record_threat += 100
                door_events.append((record.index, val))

        # Extract metadata fields
        meta = record.metadata if hasattr(record, "metadata") else {}
        if isinstance(meta, dict):
            if "battery_pct" in meta:
                battery_values.append((record.index, meta["battery_pct"]))
                if meta["battery_pct"] < 15:
                    record_threat += 20
            if "boot_count" in meta:
                boot_counts.append((record.index, meta["boot_count"]))
        
        # Accumulate threat score
        total_threat_score += record_threat

    # Compute stats
    stats = {}
    stats["threat_score"] = min(100, total_threat_score)

    temps = [v for _, v in temp_values]
    if temps:
        stats["temperature"] = {
            "min": round(min(temps), 2),
            "max": round(max(temps), 2),
            "avg": round(sum(temps) / len(temps), 2),
            "excursion_count": sum(1 for t in temps if t > 8.0),
        }

    humids = [v for _, v in humidity_values]
    if humids:
        stats["humidity"] = {
            "min": round(min(humids), 2),
            "max": round(max(humids), 2),
            "avg": round(sum(humids) / len(humids), 2),
        }

    vibs = [v for _, v in vibration_values]
    if vibs:
        shock_count = sum(1 for v in vibs if v > 2.5)
        stats["vibration"] = {
            "min": round(min(vibs), 3),
            "max": round(max(vibs), 3),
            "avg": round(sum(vibs) / len(vibs), 3),
            "shock_count": shock_count,
        }

    doors = [v for _, v in door_events]
    if doors:
        # Count open-to-close transitions
        open_count = 0
        was_open = False
        for d in doors:
            if d >= 1.0 and not was_open:
                open_count += 1
                was_open = True
            elif d < 1.0:
                was_open = False
        stats["door_state"] = {
            "open_events": open_count,
            "total_open_records": sum(1 for d in doors if d >= 1.0),
        }

    batts = [v for _, v in battery_values]
    if batts:
        stats["battery"] = {
            "start_pct": round(batts[0], 1),
            "end_pct": round(batts[-1], 1),
            "min_pct": round(min(batts), 1),
        }
        if batts[-1] < 15:
            issues.append({
                "type": "low_battery",
                "severity": "warning",
                "index": battery_values[-1][0],
                "detail": f"Battery critically low: {batts[-1]:.1f}%",
            })

    boots = [v for _, v in boot_counts]
    if boots:
        unique_boots = len(set(boots))
        stats["boot_count"] = {
            "unique_boots": unique_boots,
            "last_boot_id": int(boots[-1]),
        }
        if unique_boots > 1:
            issues.append({
                "type": "multiple_boots",
                "severity": "warning",
                "index": boot_counts[-1][0],
                "detail": f"Device rebooted {unique_boots} time(s) during this log — possible power interruption",
            })

    return {"stats": stats, "issues": issues}


def print_report(
    filepath: str,
    metadata: dict,
    verification: VerificationResult,
    ts_analysis: dict,
    sensor_analysis: dict,
    verbose: bool = False,
) -> None:
    """Print a rich formatted verification report to the console."""

    # ── Header ──
    if verification.is_valid:
        header_style = "green"
        header_icon = "✅"
        header_text = "CHAIN INTEGRITY: VALID"
    else:
        header_style = "red"
        header_icon = "🔴"
        header_text = "CHAIN INTEGRITY: COMPROMISED"

    console.print()
    console.print(Panel(
        f"[bold {header_style}]{header_icon} {header_text}[/bold {header_style}]",
        title="[bold]Tamper-Evident Black Box — Forensic Verification Report[/bold]",
        subtitle=f"File: {filepath}",
        border_style=header_style,
        padding=(1, 4),
    ))

    # ── File Metadata ──
    meta_table = Table(title="Log File Metadata", show_header=False, padding=(0, 2))
    meta_table.add_column("Field", style="cyan")
    meta_table.add_column("Value")
    meta_table.add_row("Device ID", metadata["device_id"])
    meta_table.add_row("Log Version", metadata["version"])
    meta_table.add_row("Record Count", str(metadata["record_count"]))
    meta_table.add_row("Chain Head", metadata["chain_head"][:32] + "..." if metadata["chain_head"] else "N/A")
    meta_table.add_row("Exported At", metadata["exported_at"])
    console.print(meta_table)

    # ── Verification Summary ──
    ver_table = Table(title="Hash Chain Verification", padding=(0, 2))
    ver_table.add_column("Metric", style="cyan")
    ver_table.add_column("Value")
    ver_table.add_row("Total Records", str(verification.total_records))
    ver_table.add_row("Valid Records", f"[green]{verification.valid_records}[/green]")
    ver_table.add_row(
        "Tampered Records",
        f"[red]{verification.tampered_records}[/red]" if verification.tampered_records else "0",
    )
    if verification.first_tamper_index is not None:
        ver_table.add_row("First Tamper At", f"[red]Record #{verification.first_tamper_index}[/red]")
    ver_table.add_row("Max Threat Score", str(sensor_analysis.get("stats", {}).get("threat_score", 0)))
    console.print(ver_table)

    # ── Tampered Records Detail ──
    if not verification.is_valid and verbose:
        err_table = Table(title="Tampered Record Details", padding=(0, 2))
        err_table.add_column("Index", style="red")
        err_table.add_column("Error")
        for rv in verification.records:
            if not rv.is_valid:
                for err in rv.errors:
                    err_table.add_row(str(rv.index), err)
        console.print(err_table)

    # ── Timestamp Analysis ──
    ts_table = Table(title="Timestamp Analysis", padding=(0, 2))
    ts_table.add_column("Metric", style="cyan")
    ts_table.add_column("Value")
    if ts_analysis["status"] == "analyzed":
        ts_table.add_row("Total Span", f"{ts_analysis['total_span_hours']:.1f} hours")
        ts_table.add_row("Avg Interval", f"{ts_analysis['avg_interval_sec']:.0f}s")
        ts_table.add_row("Min Interval", f"{ts_analysis['min_interval_sec']:.0f}s")
        ts_table.add_row("Max Interval", f"{ts_analysis['max_interval_sec']:.0f}s")
        ts_table.add_row(
            "Timestamp Issues",
            f"[red]{len(ts_analysis['issues'])}[/red]" if ts_analysis["issues"] else "[green]0[/green]",
        )
    console.print(ts_table)

    if ts_analysis.get("issues") and verbose:
        issue_table = Table(title="Timestamp Issues", padding=(0, 2))
        issue_table.add_column("Index", style="yellow")
        issue_table.add_column("Type")
        issue_table.add_column("Severity")
        issue_table.add_column("Detail")
        for issue in ts_analysis["issues"][:20]:  # Cap output
            sev_style = {"critical": "red", "error": "red", "warning": "yellow"}.get(
                issue["severity"], "white"
            )
            issue_table.add_row(
                str(issue["index"]),
                issue["type"],
                f"[{sev_style}]{issue['severity']}[/{sev_style}]",
                issue["detail"],
            )
        console.print(issue_table)

    # ── Sensor Analysis ──
    if sensor_analysis.get("stats"):
        sensor_table = Table(title="Sensor Data Summary", padding=(0, 2))
        sensor_table.add_column("Sensor", style="cyan")
        sensor_table.add_column("Min")
        sensor_table.add_column("Max")
        sensor_table.add_column("Avg")
        sensor_table.add_column("Notes")

        for sensor, stats in sensor_analysis["stats"].items():
            if sensor == "threat_score":
                continue
            notes = ""
            if sensor == "temperature" and stats.get("excursion_count", 0) > 0:
                notes = f"[red]⚠️ {stats['excursion_count']} excursion(s) >8°C[/red]"
            elif sensor == "vibration" and stats.get("shock_count", 0) > 0:
                notes = f"[red]⚠️ {stats['shock_count']} shock event(s)[/red]"
            elif sensor == "door_state":
                sensor_table.add_row(
                    "Door State",
                    "", "",
                    f"{stats.get('open_events', 0)} open event(s)",
                    f"{stats.get('total_open_records', 0)} records while open",
                )
                continue
            elif sensor == "battery":
                sensor_table.add_row(
                    "Battery",
                    f"{stats.get('min_pct', 0)}%", "",
                    f"{stats.get('start_pct', 0)}% → {stats.get('end_pct', 0)}%",
                    "[red]⚠️ LOW[/red]" if stats.get("end_pct", 100) < 15 else "",
                )
                continue
            elif sensor == "boot_count":
                sensor_table.add_row(
                    "Boot Count",
                    "", "",
                    f"{stats.get('unique_boots', 1)} boot(s)",
                    f"[yellow]⚠️ Multiple reboots[/yellow]" if stats.get("unique_boots", 1) > 1 else "",
                )
                continue

            sensor_table.add_row(
                sensor.title(),
                str(stats.get("min", "")),
                str(stats.get("max", "")),
                str(stats.get("avg", "")),
                notes,
            )
        console.print(sensor_table)

    # ── Final Verdict ──
    console.print()
    if verification.is_valid and not ts_analysis.get("issues"):
        console.print(Panel(
            "[bold green]VERDICT: Log integrity verified. No evidence of tampering.[/bold green]",
            border_style="green",
        ))
    elif verification.is_valid and ts_analysis.get("issues"):
        console.print(Panel(
            "[bold yellow]VERDICT: Hash chain is valid but timestamp anomalies detected. "
            "Possible clock manipulation (see PRD §4.1).[/bold yellow]",
            border_style="yellow",
        ))
    else:
        console.print(Panel(
            f"[bold red]VERDICT: Log has been tampered with. "
            f"{verification.tampered_records} record(s) failed hash verification. "
            f"Data after record #{verification.first_tamper_index} cannot be trusted.[/bold red]",
            border_style="red",
        ))
    console.print()


def verify_file(filepath: str, ecdsa_public_key: ecdsa.VerifyingKey | None = None, verbose: bool = False) -> VerificationResult:
    """Full verification pipeline for a single log file."""
    records, metadata = load_log(filepath)
    genesis = metadata.get("genesis_hash", GENESIS_HASH)

    # Run verification
    verification = verify_chain(records, genesis_hash=genesis, ecdsa_public_key=ecdsa_public_key)

    # Run analyses
    ts_analysis = analyze_timestamps(records)
    sensor_analysis = analyze_sensor_data(records)

    # Print report
    print_report(filepath, metadata, verification, ts_analysis, sensor_analysis, verbose)

    return verification


def main():
    parser = argparse.ArgumentParser(
        description="Verify tamper-evident hash chain log integrity.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  uv run python -m verifier.verify simulation/sample_logs/normal_run.json
  uv run python -m verifier.verify simulation/sample_logs/tampered_run.json --verbose
  uv run python -m verifier.verify log.json --hmac-key "my-secret-key"
        """,
    )
    parser.add_argument("logfile", help="Path to the JSON log file to verify")
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed per-record error information",
    )
    parser.add_argument(
        "--ecdsa-pub-key",
        type=str,
        default=None,
        help="Path to ECDSA public key file for signature verification",
    )
    parser.add_argument(
        "--json-output",
        type=str,
        default=None,
        help="Export verification result as JSON to this path",
    )
    args = parser.parse_args()

    ecdsa_public_key = None
    if args.ecdsa_pub_key:
        with open(args.ecdsa_pub_key, "rb") as f:
            ecdsa_public_key = ecdsa.VerifyingKey.from_pem(f.read())
            
    result = verify_file(args.logfile, ecdsa_public_key=ecdsa_public_key, verbose=args.verbose)

    if args.json_output:
        output = {
            "file": args.logfile,
            "is_valid": result.is_valid,
            "total_records": result.total_records,
            "valid_records": result.valid_records,
            "tampered_records": result.tampered_records,
            "first_tamper_index": result.first_tamper_index,
            "verified_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(args.json_output, "w") as f:
            json.dump(output, f, indent=2)
        console.print(f"[dim]JSON report saved to: {args.json_output}[/dim]")

    # Exit code: 0 = valid, 1 = tampered
    sys.exit(0 if result.is_valid else 1)


if __name__ == "__main__":
    main()
