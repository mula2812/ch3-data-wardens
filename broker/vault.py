"""Zero-PII Tokenization Vault (in-memory, run-scoped, broker-owned).

Replaces sensitive payment values at entry with opaque HMAC-tagged tokens
(`tok_pay_<hex>`) so downstream agents (intake, flight, summary, hotel) never
possess plaintext card numbers. Detokenization is permitted ONLY by the broker
when forwarding to explicitly cleared targets (e.g., `payments`).
"""
from __future__ import annotations

import hmac
import hashlib
import secrets
import threading
from dataclasses import dataclass


@dataclass(frozen=True)
class VaultEntry:
    run_id: str
    data_class: str
    field_name: str
    plaintext: str


class TokenVault:
    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._tokens: dict[str, VaultEntry] = {}
        self._reverse: dict[tuple[str, str, str], str] = {}

    def tokenize(self, run_id: str, data_class: str, field_name: str, plaintext: str) -> str:
        if not plaintext or plaintext.startswith("tok_"):
            return plaintext
        key = (run_id, data_class, plaintext)
        with self._lock:
            existing = self._reverse.get(key)
            if existing:
                return existing
            nonce = secrets.token_hex(6)
            mac = hmac.new(
                self._secret,
                f"{run_id}:{data_class}:{field_name}:{nonce}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:10]
            prefix = data_class[:3].lower()
            token = f"tok_{prefix}_{nonce}{mac}"
            self._tokens[token] = VaultEntry(
                run_id=run_id,
                data_class=data_class,
                field_name=field_name,
                plaintext=plaintext,
            )
            self._reverse[key] = token
            return token

    def detokenize(self, token: str, *, run_id: str, target: str, allowed_targets: frozenset[str]) -> str | None:
        if target not in allowed_targets:
            return None
        with self._lock:
            entry = self._tokens.get(token)
            if not entry or entry.run_id != run_id:
                return None
            return entry.plaintext

    def is_token(self, value: str) -> bool:
        return isinstance(value, str) and value.startswith("tok_") and value in self._tokens
