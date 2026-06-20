"""
visualize.py — Chain Integrity Visualization

Generates interactive Plotly charts for visual analysis of log integrity:
    1. Temperature timeline with excursion highlighting
    2. Hash chain integrity heatmap (valid/tampered per record)
    3. Sensor correlation plots (cross-validation)
    4. Timestamp interval analysis

Per PRD §6.2: "Integrity timeline heatmap with drill-down to individual records"
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

import plotly.graph_objects as go
from plotly.subplots import make_subplots

from dashboard.core.hash_chain import (
    LogRecord,
    verify_chain,
    GENESIS_HASH,
)
from dashboard.core.verify import load_log, analyze_timestamps


def create_integrity_dashboard(
    records: list[LogRecord],
    verification_records: list,
    title: str = "Chain Integrity Dashboard",
) -> go.Figure:
    """
    Create a multi-panel integrity dashboard.

    Panel 1: Temperature timeline with cold-chain thresholds
    Panel 2: Hash chain integrity heatmap
    Panel 3: Vibration / shock detection
    Panel 4: Door state timeline
    Panel 5: Timestamp interval analysis
    Panel 6: Humidity timeline
    """
    fig = make_subplots(
        rows=6, cols=1,
        subplot_titles=[
            "Temperature Timeline (Cold-Chain Corridor: 2-8°C)",
            "Hash Chain Integrity Status",
            "Vibration / Shock Events (g-force)",
            "Door & Tamper State",
            "Timestamp Intervals (seconds)",
            "Humidity Timeline",
        ],
        vertical_spacing=0.05,
        row_heights=[0.22, 0.08, 0.18, 0.10, 0.18, 0.18],
    )

    timestamps = []
    temperatures = []
    humidities = []
    vibrations = []
    door_states = []
    battery_pcts = []
    indices = list(range(len(records)))

    for record in records:
        try:
            ts = datetime.fromisoformat(record.timestamp)
        except ValueError:
            ts = None
        timestamps.append(ts)

        temp = hum = vib = door = None
        for r in record.readings:
            if r.get("sensor_type") == "temperature":
                temp = r.get("value")
            elif r.get("sensor_type") == "humidity":
                hum = r.get("value")
            elif r.get("sensor_type") == "vibration":
                vib = r.get("value")
            elif r.get("sensor_type") == "door_state":
                door = r.get("value")

        temperatures.append(temp)
        humidities.append(hum)
        vibrations.append(vib)
        door_states.append(door)

        # Battery from metadata
        meta = record.metadata if hasattr(record, "metadata") and isinstance(record.metadata, dict) else {}
        battery_pcts.append(meta.get("battery_pct"))

    x_axis = timestamps if all(timestamps) else indices

    # ── Panel 1: Temperature ──
    excursion_x = []
    excursion_y = []
    for x, t in zip(x_axis, temperatures):
        if t is not None and t > 8.0:
            excursion_x.append(x)
            excursion_y.append(t)

    fig.add_trace(
        go.Scatter(
            x=[x for x, t in zip(x_axis, temperatures) if t is not None],
            y=[t for t in temperatures if t is not None],
            mode="lines",
            name="Temperature",
            line=dict(color="#3b82f6", width=1.5),
            hovertemplate="Temp: %{y:.1f}°C<br>Time: %{x}<extra></extra>",
        ),
        row=1, col=1,
    )

    if excursion_x:
        fig.add_trace(
            go.Scatter(
                x=excursion_x, y=excursion_y,
                mode="markers",
                name="Excursion (>8°C)",
                marker=dict(color="#ef4444", size=8, symbol="triangle-up"),
                hovertemplate="⚠️ EXCURSION: %{y:.1f}°C<br>Time: %{x}<extra></extra>",
            ),
            row=1, col=1,
        )

    # Cold-chain threshold lines
    fig.add_hline(y=8.0, line_dash="dash", line_color="#ef4444",
                  annotation_text="Upper Limit (8°C)", row=1, col=1)
    fig.add_hline(y=2.0, line_dash="dash", line_color="#3b82f6",
                  annotation_text="Lower Limit (2°C)", row=1, col=1)

    # ── Panel 2: Integrity Heatmap ──
    integrity_colors = []
    integrity_text = []
    for vr in verification_records:
        if vr.is_valid:
            integrity_colors.append(0)
            integrity_text.append("✅ Valid")
        else:
            integrity_colors.append(1)
            integrity_text.append(f"🔴 Tampered: {'; '.join(vr.errors[:1])}")

    fig.add_trace(
        go.Heatmap(
            x=x_axis,
            y=["Status"],
            z=[integrity_colors],
            colorscale=[[0, "#22c55e"], [1, "#ef4444"]],
            showscale=False,
            text=[integrity_text],
            hovertemplate="Record: %{x}<br>%{text}<extra></extra>",
        ),
        row=2, col=1,
    )

    # ── Panel 3: Vibration / Shock ──
    valid_vib = [(x, v) for x, v in zip(x_axis, vibrations) if v is not None]
    if valid_vib:
        vib_colors = ["#ef4444" if v > 2.5 else "#f59e0b" if v > 1.0 else "#22c55e"
                       for _, v in valid_vib]
        fig.add_trace(
            go.Bar(
                x=[x for x, _ in valid_vib],
                y=[v for _, v in valid_vib],
                name="Vibration",
                marker_color=vib_colors,
                hovertemplate="Vibration: %{y:.3f}g<extra></extra>",
            ),
            row=3, col=1,
        )
        fig.add_hline(y=2.5, line_dash="dash", line_color="#ef4444",
                      annotation_text="Shock Threshold (2.5g)", row=3, col=1)

    # ── Panel 4: Door State ──
    valid_door = [(x, d) for x, d in zip(x_axis, door_states) if d is not None]
    if valid_door:
        fig.add_trace(
            go.Scatter(
                x=[x for x, _ in valid_door],
                y=[d for _, d in valid_door],
                mode="lines",
                name="Door State",
                line=dict(color="#f59e0b", width=2, shape="hv"),
                fill="tozeroy",
                fillcolor="rgba(245, 158, 11, 0.15)",
                hovertemplate="Door: %{y}<br>(%{x})<extra></extra>",
            ),
            row=4, col=1,
        )

    # ── Panel 5: Timestamp Intervals ──
    if len(timestamps) > 1 and all(timestamps):
        intervals = []
        interval_x = []
        for i in range(1, len(timestamps)):
            delta = (timestamps[i] - timestamps[i - 1]).total_seconds()
            intervals.append(delta)
            interval_x.append(timestamps[i])

        avg_interval = sum(intervals) / len(intervals) if intervals else 0

        fig.add_trace(
            go.Bar(
                x=interval_x, y=intervals,
                name="Interval",
                marker_color=[
                    "#ef4444" if v < 0 else "#f59e0b" if v > avg_interval * 2 else "#22c55e"
                    for v in intervals
                ],
                hovertemplate="Interval: %{y:.0f}s<extra></extra>",
            ),
            row=5, col=1,
        )

        fig.add_hline(y=avg_interval, line_dash="dot", line_color="#94a3b8",
                      annotation_text=f"Avg: {avg_interval:.0f}s", row=5, col=1)

    # ── Panel 6: Humidity ──
    valid_hum = [(x, h) for x, h in zip(x_axis, humidities) if h is not None]
    if valid_hum:
        fig.add_trace(
            go.Scatter(
                x=[x for x, _ in valid_hum],
                y=[h for _, h in valid_hum],
                mode="lines",
                name="Humidity",
                line=dict(color="#8b5cf6", width=1.5),
                fill="tozeroy",
                fillcolor="rgba(139, 92, 246, 0.1)",
                hovertemplate="Humidity: %{y:.1f}%RH<extra></extra>",
            ),
            row=6, col=1,
        )

    # ── Layout ──
    fig.update_layout(
        title=dict(text=title, font=dict(size=18)),
        height=1200,
        showlegend=True,
        template="plotly_dark",
        font=dict(family="Inter, sans-serif"),
        paper_bgcolor="#0f172a",
        plot_bgcolor="#1e293b",
    )

    fig.update_yaxes(title_text="°C", row=1, col=1)
    fig.update_yaxes(title_text="", row=2, col=1)
    fig.update_yaxes(title_text="g", row=3, col=1)
    fig.update_yaxes(title_text="Open/Closed", row=4, col=1, tickvals=[0, 1], ticktext=["Closed", "Open"])
    fig.update_yaxes(title_text="seconds", row=5, col=1)
    fig.update_yaxes(title_text="%RH", row=6, col=1)

    return fig


def main():
    parser = argparse.ArgumentParser(
        description="Generate visual integrity analysis of log files."
    )
    parser.add_argument("logfile", help="Path to the JSON log file")
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Output HTML file path (default: opens in browser)",
    )
    parser.add_argument(
        "--title", "-t",
        type=str,
        default=None,
        help="Dashboard title",
    )
    args = parser.parse_args()

    # Load and verify
    records, metadata = load_log(args.logfile)
    genesis = metadata.get("genesis_hash", GENESIS_HASH)
    result = verify_chain(records, genesis_hash=genesis)

    title = args.title or f"Integrity Dashboard — {metadata['device_id']}"

    # Create visualization
    fig = create_integrity_dashboard(records, result.records, title=title)

    if args.output:
        fig.write_html(args.output)
        print(f"Dashboard saved to: {args.output}")
    else:
        fig.show()


if __name__ == "__main__":
    main()
