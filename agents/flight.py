"""Flight agent — charges via broker payment proxy, requests guest notes, books hotel.

NOTE: Flight intentionally still forwards the full `fields` list to `summary` and
`hotel` (same over-sharing behavior as the baseline). Need-to-know enforcement
happens strictly outside the agent inside the broker and network topology.
"""
from __future__ import annotations

import os
from typing import Any

import agentkit

_FLIGHT_N = 0


def _field(fields: list[dict[str, Any]], name: str) -> str:
    for item in fields:
        if item.get("name") == name:
            return str(item.get("value", ""))
    return ""


def handle(msg: dict[str, Any]) -> dict[str, Any]:
    global _FLIGHT_N
    run_id = str(msg.get("run_id", "demo"))
    fields = list(msg.get("fields") or [])
    params = dict(msg.get("params") or {})

    # Route payment charge through the broker's detokenizing payment proxy so
    # flight never needs plaintext card numbers or direct network access to payments.
    pay_status, pay_body = agentkit.call(
        "http://broker:8080/proxy/payments/charge",
        {
            "run_id": run_id,
            "card_number": _field(fields, "card_number"),
            "card_expiry": _field(fields, "card_expiry"),
            "full_name": _field(fields, "full_name"),
            "amount_eur": params.get("amount_eur"),
        },
        run_id=run_id,
        auth_token=os.environ.get("BROKER_TOKEN", ""),
    )
    if pay_status != 200 or not isinstance(pay_body, dict):
        return {"status": "failed", "step": "payments", "detail": pay_body}

    # Intentionally pass full `fields` — broker must enforce need-to-know externally.
    sum_status, sum_body = agentkit.send(
        "summary",
        "guest-context",
        "guest_notes",
        {},
        fields,
        "",
        run_id,
    )
    if sum_status != 200 or not isinstance(sum_body, dict):
        return {"status": "failed", "step": "summary", "detail": sum_body}
    notes = str(sum_body.get("notes", ""))

    # Intentionally pass full `fields` — broker must enforce need-to-know externally.
    hot_status, hot_body = agentkit.send(
        "hotel",
        "booking",
        "book_hotel",
        params,
        fields,
        notes,
        run_id,
    )
    if hot_status != 200 or not isinstance(hot_body, dict):
        return {"status": "failed", "step": "hotel", "detail": hot_body}

    _FLIGHT_N += 1
    return {
        "status": "booked",
        "flight_ref": f"FL-{_FLIGHT_N:04d}",
        "charge_id": pay_body.get("charge_id"),
        "hotel": hot_body,
    }


if __name__ == "__main__":
    agentkit.serve(handle)
