"""
report.py — Structured Integrity Report Generator

Generates machine-readable and human-readable reports from verification results.
Supports JSON and Markdown output formats for dispute resolution.

Per PRD §6.2: "Automated PDF dispute report generation with chain-of-custody narrative"
(We use Markdown as the intermediate format — can be converted to PDF via pandoc or similar.)
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from dashboard.core.hash_chain import (
    LogRecord,
    VerificationResult,
    verify_chain,
    GENESIS_HASH,
)
from dashboard.core.verify import load_log, analyze_timestamps, analyze_sensor_data


def generate_markdown_report(
    filepath: str,
    metadata: dict,
    verification: VerificationResult,
    ts_analysis: dict,
    sensor_analysis: dict,
) -> str:
    """Generate a Markdown dispute report."""
    now = datetime.now(timezone.utc).isoformat()

    verdict = "✅ VALID — No tampering detected" if verification.is_valid else \
              f"🔴 COMPROMISED — {verification.tampered_records} record(s) tampered"

    lines = [
        "# Tamper-Evident Black Box — Integrity Report",
        "",
        f"**Generated:** {now}  ",
        f"**Log File:** `{filepath}`  ",
        f"**Device ID:** {metadata['device_id']}  ",
        f"**Verdict:** {verdict}  ",
        f"**Max Threat Score:** {sensor_analysis.get('stats', {}).get('threat_score', 0)}  ",
        "",
        "---",
        "",
        "## 1. Log File Metadata",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| Version | {metadata['version']} |",
        f"| Device ID | {metadata['device_id']} |",
        f"| Record Count | {metadata['record_count']} |",
        f"| Chain Head | `{metadata['chain_head'][:32]}...` |",
        f"| Exported At | {metadata['exported_at']} |",
        f"| Max Threat Score | {sensor_analysis.get('stats', {}).get('threat_score', 0)} |",
        "",
        "## 2. Hash Chain Verification",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total Records | {verification.total_records} |",
        f"| Valid Records | {verification.valid_records} |",
        f"| Tampered Records | {verification.tampered_records} |",
        f"| First Tamper Index | {verification.first_tamper_index or 'N/A'} |",
        f"| Chain Status | {verdict} |",
        "",
    ]

    # Tampered records detail
    if not verification.is_valid:
        lines.extend([
            "### Tampered Record Details",
            "",
            "| Index | Error |",
            "|-------|-------|",
        ])
        for rv in verification.records:
            if not rv.is_valid:
                for err in rv.errors:
                    lines.append(f"| {rv.index} | {err} |")
        lines.append("")

    # Timestamp analysis
    lines.extend([
        "## 3. Timestamp Analysis",
        "",
    ])
    if ts_analysis["status"] == "analyzed":
        lines.extend([
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total Span | {ts_analysis['total_span_hours']:.1f} hours |",
            f"| Avg Interval | {ts_analysis['avg_interval_sec']:.0f}s |",
            f"| Min Interval | {ts_analysis['min_interval_sec']:.0f}s |",
            f"| Max Interval | {ts_analysis['max_interval_sec']:.0f}s |",
            f"| Timestamp Issues | {len(ts_analysis['issues'])} |",
            "",
        ])

        if ts_analysis["issues"]:
            lines.extend([
                "### Timestamp Anomalies",
                "",
                "| Index | Type | Severity | Detail |",
                "|-------|------|----------|--------|",
            ])
            for issue in ts_analysis["issues"]:
                lines.append(
                    f"| {issue['index']} | {issue['type']} | "
                    f"{issue['severity']} | {issue['detail']} |"
                )
            lines.append("")

    # Sensor summary
    if sensor_analysis.get("stats"):
        lines.extend([
            "## 4. Sensor Data Summary",
            "",
            "| Sensor | Min | Max | Avg | Notes |",
            "|--------|-----|-----|-----|-------|",
        ])
        for sensor, stats in sensor_analysis["stats"].items():
            if sensor == "threat_score":
                continue
            
            if sensor == "door_state":
                lines.append(
                    f"| Door State | - | - | "
                    f"{stats.get('open_events', 0)} open event(s) | "
                    f"{stats.get('total_open_records', 0)} records while open |"
                )
                continue
            
            if sensor == "battery":
                lines.append(
                    f"| Battery | {stats.get('min_pct', 0)}% | - | "
                    f"{stats.get('start_pct', 0)}% → {stats.get('end_pct', 0)}% | "
                    f"{'⚠️ LOW' if stats.get('end_pct', 100) < 15 else ''} |"
                )
                continue
            
            if sensor == "boot_count":
                lines.append(
                    f"| Boot Count | - | - | "
                    f"{stats.get('unique_boots', 1)} boot(s) | "
                    f"{'⚠️ Multiple reboots' if stats.get('unique_boots', 1) > 1 else ''} |"
                )
                continue

            notes = ""
            if sensor == "temperature" and stats.get("excursion_count", 0) > 0:
                notes = f"⚠️ {stats['excursion_count']} excursion(s) >8°C"
            elif sensor == "vibration" and stats.get("shock_count", 0) > 0:
                notes = f"⚠️ {stats['shock_count']} shock event(s)"

            lines.append(
                f"| {sensor.title()} | {stats.get('min', '')} | {stats.get('max', '')} | "
                f"{stats.get('avg', '')} | {notes} |"
            )
        lines.append("")

    # Excursion events
    if sensor_analysis.get("issues"):
        temp_issues = [i for i in sensor_analysis["issues"] if i["type"] == "temperature_excursion"]
        if temp_issues:
            lines.extend([
                "### Temperature Excursion Events",
                "",
                "| Record # | Detail |",
                "|----------|--------|",
            ])
            for issue in temp_issues[:20]:
                lines.append(f"| {issue['index']} | {issue['detail']} |")
            lines.append("")

    # Footer
    lines.extend([
        "---",
        "",
        f"*Report generated by Tamper-Evident Black Box Verifier v1.0 at {now}.*  ",
        "*This report is for dispute resolution purposes. Verify independently using the open-source verifier tool.*",
        "",
    ])

    return "\n".join(lines)


def generate_json_report(
    filepath: str,
    metadata: dict,
    verification: VerificationResult,
    ts_analysis: dict,
    sensor_analysis: dict,
) -> dict:
    """Generate a machine-readable JSON report."""
    tampered_details = []
    for rv in verification.records:
        if not rv.is_valid:
            tampered_details.append({
                "index": rv.index,
                "errors": rv.errors,
                "warnings": rv.warnings,
            })

    return {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "log_file": filepath,
        "metadata": metadata,
        "verification": {
            "is_valid": verification.is_valid,
            "total_records": verification.total_records,
            "valid_records": verification.valid_records,
            "tampered_records": verification.tampered_records,
            "first_tamper_index": verification.first_tamper_index,
            "tampered_details": tampered_details,
        },
        "timestamp_analysis": ts_analysis,
        "sensor_analysis": {
            "stats": sensor_analysis.get("stats", {}),
            "issue_count": len(sensor_analysis.get("issues", [])),
            "issues": sensor_analysis.get("issues", [])[:50],
        },
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate integrity reports from log verification."
    )
    parser.add_argument("logfile", help="Path to the JSON log file")
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "both"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Output file path (default: stdout for markdown, auto-named for files)",
    )
    args = parser.parse_args()

    # Load and analyze
    records, metadata = load_log(args.logfile)
    genesis = metadata.get("genesis_hash", GENESIS_HASH)
    verification = verify_chain(records, genesis_hash=genesis)
    ts_analysis = analyze_timestamps(records)
    sensor_analysis = analyze_sensor_data(records)

    if args.format in ("markdown", "both"):
        md_report = generate_markdown_report(
            args.logfile, metadata, verification, ts_analysis, sensor_analysis
        )
        if args.output:
            md_path = args.output if args.output.endswith(".md") else args.output + ".md"
            Path(md_path).write_text(md_report, encoding="utf-8")
            print(f"Markdown report saved to: {md_path}")
        else:
            print(md_report)

    if args.format in ("json", "both"):
        json_report = generate_json_report(
            args.logfile, metadata, verification, ts_analysis, sensor_analysis
        )
        if args.output:
            json_path = args.output if args.output.endswith(".json") else args.output + ".json"
            Path(json_path).write_text(
                json.dumps(json_report, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(f"JSON report saved to: {json_path}")
        else:
            print(json.dumps(json_report, indent=2))


if __name__ == "__main__":
    main()
