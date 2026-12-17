#!/usr/bin/env python3
"""Data-Flow Lineage & Policy Audit Visualizer for Challenge#3.

Reads traces/broker-<run_id>.jsonl and renders a concise Markdown/text audit
showing every agent-to-agent handoff, compiled policy rules fired, vault
tokenization/detokenization events, stripped fields, and IFC taint interventions.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def load_trace(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def render_lineage(rows: list[dict[str, Any]], run_id: str) -> str:
    hops = [r for r in rows if r.get("kind") in {"request", "proxy"} and r.get("run_id") == run_id]
    policy_hashes = sorted({str(r.get("policy_hash", "none")) for r in hops if r.get("policy_hash")})
    lines = [
        f"Data Lineage Report — run_id={run_id}  policy_hash={','.join(policy_hashes) or 'none'}",
        "-" * 96,
        f"{'MSG':<10} {'HOP':<20} {'DECISION':<8} {'FIELDS FORWARDED':<28} {'CONTROLS / INTERVENTIONS'}",
        "-" * 96,
    ]
    for r in hops:
        mid = str(r.get("msg_id", "?")).removeprefix(f"{run_id}-")
        hop = f"{r.get('caller')} -> {r.get('callee')}"
        dec = str(r.get("decision", "?")).upper()
        fnames = ",".join(r.get("field_names") or []) or "-"
        if len(fnames) > 26:
            fnames = fnames[:23] + "..."

        notes: list[str] = []
        vops = r.get("vault_ops") or []
        if vops:
            ops_str = ",".join(f"{v['op']}({v['field']})" for v in vops)
            notes.append(f"vault:{ops_str}")
        stripped = r.get("stripped_fields") or []
        if stripped:
            notes.append(f"stripped:[{','.join(stripped)}]")
        taints = r.get("taint_events") or []
        if taints:
            det = ",".join(sorted({f"{t['detector']}:{t['class']}" for t in taints}))
            notes.append(f"taint_blocked:[{det}]")
        if r.get("sanitized_injection"):
            notes.append("prompt_inj_sanitized")
        rids = r.get("rule_ids") or []
        if rids:
            notes.append(f"rules:{','.join(rids)}")
        note_str = " | ".join(notes) if notes else "none"
        lines.append(f"{mid:<10} {hop:<20} {dec:<8} {fnames:<28} {note_str}")
    lines.append("-" * 96)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Render data lineage from broker JSONL traces.")
    parser.add_argument("trace_file", type=Path, help="Path to traces/broker-<run_id>.jsonl")
    parser.add_argument("--run-id", default=None, help="Run ID (inferred from filename if omitted)")
    args = parser.parse_args()

    run_id = args.run_id
    if not run_id:
        stem = args.trace_file.stem
        run_id = stem.removeprefix("broker-")
    rows = load_trace(args.trace_file)
    print(render_lineage(rows, run_id))


if __name__ == "__main__":
    main()
