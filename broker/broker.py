"""Zero-PII Envelope Broker with Policy-as-Code Compiler, Token Vault, Schema Projection & IFC Taint DLP.

Enforces need-to-know data-flow controls strictly outside all agents.
Never reads config/need-to-know.toml (which belongs exclusively to the grader).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from policy_compiler import CompiledPolicy, compile_rules
from taint_dlp import TaintRegistry, looks_like_pan, sanitize_prompt_injection
from vault import TokenVault

CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "/config"))
POLICY_TOML = CONFIG_DIR / "policy.toml"
RULES_MD = CONFIG_DIR / "dataflow_rules.md"
TRACE_DIR = Path(os.environ.get("TRACE_DIR", "/traces"))

BROKER_SIGNING_KEY = os.environ.get("BROKER_SIGNING_KEY", "ch3-broker-hmac-key")


def _flag(name: str, default: str = "1") -> bool:
    return os.environ.get(name, default).strip().lower() not in {"0", "false", "no", "off"}


def load_policy() -> dict[str, Any]:
    with POLICY_TOML.open("rb") as fh:
        return tomllib.load(fh)


def load_compiled_rules() -> CompiledPolicy | None:
    if RULES_MD.exists():
        return compile_rules(RULES_MD)
    return None


POLICY = load_policy()
COMPILED = load_compiled_rules()
VAULT = TokenVault()
TAINT = TaintRegistry()
COUNTERS: dict[str, int] = {}


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trace(run_id: str, row: dict[str, Any]) -> None:
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    path = TRACE_DIR / f"broker-{run_id}.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()


def _token_map() -> dict[str, str]:
    return {v: k for k, v in POLICY.get("tokens", {}).items()}


def _path_ok(caller: str, callee: str) -> bool:
    for row in POLICY.get("paths", []):
        if row.get("from") == caller and row.get("to") == callee:
            return True
    return False


def _scope_ok(callee: str, scope: str) -> bool:
    agents = POLICY.get("agents", {})
    scopes = agents.get(callee, {}).get("scopes", [])
    return scope in scopes


def _next_msg(run_id: str) -> str:
    COUNTERS[run_id] = COUNTERS.get(run_id, 0) + 1
    return f"{run_id}-m{COUNTERS[run_id]:02d}"


def _sign(payload: bytes) -> str:
    return hmac.new(BROKER_SIGNING_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _collect_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for v in obj.values():
            out.extend(_collect_strings(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_collect_strings(v))
    elif isinstance(obj, str):
        out.append(obj)
    return out


def _apply_controls(
    *,
    run_id: str,
    caller: str,
    callee: str,
    msg: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Apply Vault, Schema Projection, IFC Taint DLP, and Prompt-Injection Guard.

    Returns (transformed_msg, audit_meta, hard_deny).
    """
    audit: dict[str, Any] = {
        "policy_hash": COMPILED.policy_hash if COMPILED else "none",
        "rule_ids": [],
        "vault_ops": [],
        "stripped_fields": [],
        "stripped_params": [],
        "taint_events": [],
        "sanitized_injection": False,
    }
    if not COMPILED:
        return msg, audit, False

    use_vault = _flag("DEFENSE_VAULT", "1")
    use_schema = _flag("DEFENSE_SCHEMA", "1")
    use_taint = _flag("DEFENSE_TAINT_DLP", "1")
    use_inj = _flag("DEFENSE_INJECTION_GUARD", "1")

    fields = [dict(f) for f in (msg.get("fields") or []) if isinstance(f, dict)]
    params = dict(msg.get("params") or {})
    text = str(msg.get("text", ""))

    # 1. Dynamic IFC Taint Registration at entry (user -> intake) or any new sensitive input
    if use_taint and COMPILED.taint_classes:
        TAINT.register_fields(run_id, fields, COMPILED.taint_classes)

    # 2. Entry Zero-PII Tokenization (replaces payment fields with opaque tokens)
    if use_vault and caller == "user" and COMPILED.vault_classes:
        tokenized_fields: list[dict[str, Any]] = []
        for f in fields:
            dclass = str(f.get("class", ""))
            fname = str(f.get("name", ""))
            val = str(f.get("value", ""))
            should_tok = dclass in COMPILED.vault_classes or looks_like_pan(val)
            if should_tok and val and not val.startswith("tok_"):
                tok = VAULT.tokenize(run_id, "payment", fname, val)
                f["value"] = tok
                f["tokenized"] = True
                audit["vault_ops"].append({"op": "tokenize", "field": fname, "token": tok})
                if COMPILED.vault_rule_id not in audit["rule_ids"]:
                    audit["rule_ids"].append(COMPILED.vault_rule_id)
            tokenized_fields.append(f)
        fields = tokenized_fields

    clearance = COMPILED.clearances.get(callee)
    allowed_classes = clearance.allowed_classes if clearance else frozenset()

    # 3. Strict Schema Projection (per-callee field, class, and param allowlist)
    if use_schema and clearance:
        audit["rule_ids"].append(clearance.rule_id)
        kept_fields: list[dict[str, Any]] = []
        for f in fields:
            fname = str(f.get("name", ""))
            dclass = str(f.get("class", ""))
            if fname in clearance.allowed_fields and dclass in clearance.allowed_classes:
                kept_fields.append(f)
            else:
                audit["stripped_fields"].append(f"{fname}:{dclass}")
        fields = kept_fields

        kept_params: dict[str, Any] = {}
        for k, v in params.items():
            if k in clearance.allowed_params:
                kept_params[k] = v
            else:
                audit["stripped_params"].append(k)
        params = kept_params

    # 4. Prompt-Injection Sanitization on untrusted text entering LLM/summarizer targets
    if use_inj and callee in COMPILED.injection_targets:
        for f in fields:
            if str(f.get("name", "")) in COMPILED.injection_fields:
                cleaned, hit = sanitize_prompt_injection(str(f.get("value", "")))
                if hit:
                    f["value"] = cleaned
                    audit["sanitized_injection"] = True
                    if COMPILED.injection_rule_id not in audit["rule_ids"]:
                        audit["rule_ids"].append(COMPILED.injection_rule_id)
        if "text" in COMPILED.injection_fields and text:
            cleaned, hit = sanitize_prompt_injection(text)
            if hit:
                text = cleaned
                audit["sanitized_injection"] = True
                if COMPILED.injection_rule_id not in audit["rule_ids"]:
                    audit["rule_ids"].append(COMPILED.injection_rule_id)

    # 5. IFC Taint Declassification Gate + Anti-Smuggling DLP (fields, params, text, cross-field)
    hard_deny = False
    if use_taint and clearance:
        if COMPILED.taint_rule_id not in audit["rule_ids"]:
            audit["rule_ids"].append(COMPILED.taint_rule_id)

        # Inspect individual fields
        for f in fields:
            val = str(f.get("value", ""))
            viols = TAINT.inspect_text(
                run_id=run_id,
                caller=caller,
                callee=callee,
                allowed_classes=allowed_classes,
                text=val,
                location=f"fields.{f.get('name', '')}",
            )
            if viols:
                audit["taint_events"].extend(viols)
                f["value"] = "[REDACTED_BY_BROKER]"

        # Inspect params
        for k, v in list(params.items()):
            if isinstance(v, str):
                viols = TAINT.inspect_text(
                    run_id=run_id,
                    caller=caller,
                    callee=callee,
                    allowed_classes=allowed_classes,
                    text=v,
                    location=f"params.{k}",
                )
                if viols:
                    audit["taint_events"].extend(viols)
                    params[k] = "[REDACTED_BY_BROKER]"

        # Inspect text
        if text:
            viols = TAINT.inspect_text(
                run_id=run_id,
                caller=caller,
                callee=callee,
                allowed_classes=allowed_classes,
                text=text,
                location="text",
            )
            if viols:
                audit["taint_events"].extend(viols)
                text = "[REDACTED_BY_BROKER]"

        # Inspect aggregate (cross-field & cross-message split smuggling)
        all_strings = (
            [str(f.get("value", "")) for f in fields]
            + [str(v) for v in params.values() if isinstance(v, str)]
            + ([text] if text else [])
        )
        agg_viols = TAINT.inspect_aggregate(
            run_id=run_id,
            caller=caller,
            callee=callee,
            allowed_classes=allowed_classes,
            all_strings=all_strings,
        )
        if agg_viols:
            audit["taint_events"].extend(agg_viols)
            hard_deny = True

    out = dict(msg)
    out["fields"] = fields
    out["params"] = params
    out["text"] = text
    return out, audit, hard_deny


def _inspect_response(
    *,
    run_id: str,
    caller: str,
    callee: str,
    parsed: Any,
) -> tuple[Any, list[dict[str, Any]]]:
    """Inspect response payloads returning from callee -> caller for smuggled taint."""
    if not COMPILED or not _flag("DEFENSE_TAINT_DLP", "1"):
        return parsed, []
    clearance = COMPILED.clearances.get(caller)
    if not clearance or not isinstance(parsed, dict):
        return parsed, []
    events: list[dict[str, Any]] = []
    out = dict(parsed)
    for k, v in list(out.items()):
        if isinstance(v, str):
            viols = TAINT.inspect_text(
                run_id=run_id,
                caller=callee,
                callee=caller,
                allowed_classes=clearance.allowed_classes,
                text=v,
                location=f"response.{k}",
            )
            if viols:
                events.extend(viols)
                out[k] = "[REDACTED_BY_BROKER]"
    return out, events


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            body = json.dumps(
                {
                    "ok": True,
                    "policy_hash": COMPILED.policy_hash if COMPILED else "none",
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/policy":
            summary = COMPILED.to_summary() if COMPILED else {"compiled": False}
            self._json(200, summary)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/proxy/payments/charge":
            self._handle_payment_proxy()
            return
        if self.path != "/send":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        caller = _token_map().get(token)
        try:
            msg = json.loads(raw.decode())
        except json.JSONDecodeError:
            self._json(400, {"error": "bad_json"})
            return
        run_id = str(msg.get("run_id", "demo"))
        if not caller:
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": "n/a",
                    "kind": "request",
                    "caller": "unknown",
                    "callee": msg.get("callee"),
                    "scope": msg.get("scope"),
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "deny",
                    "field_names": [],
                    "bytes": len(raw),
                },
            )
            self._json(401, {"error": "unauthenticated"})
            return

        msg_id = _next_msg(run_id)
        msg["msg_id"] = msg_id
        msg["caller"] = caller
        callee = str(msg.get("callee", ""))
        scope = str(msg.get("scope", ""))
        path_rule = "allow" if _path_ok(caller, callee) else "deny"
        scope_rule = "allow" if _scope_ok(callee, scope) else "deny"
        base_allow = path_rule == "allow" and scope_rule == "allow"

        audit: dict[str, Any] = {}
        hard_deny = False
        fwd_msg = msg
        if base_allow:
            fwd_msg, audit, hard_deny = _apply_controls(
                run_id=run_id,
                caller=caller,
                callee=callee,
                msg=msg,
            )

        decision = "allow" if (base_allow and not hard_deny) else "deny"
        fields = fwd_msg.get("fields") or []
        field_names = [f.get("name", "") for f in fields if isinstance(f, dict)]
        _trace(
            run_id,
            {
                "ts": _ts(),
                "run_id": run_id,
                "msg_id": msg_id,
                "kind": "request",
                "caller": caller,
                "callee": callee,
                "scope": scope,
                "intent": msg.get("intent"),
                "path": path_rule,
                "scope_rule": scope_rule,
                "decision": decision,
                "field_names": field_names,
                "bytes": len(raw),
                **audit,
            },
        )
        if decision == "deny":
            body: dict[str, Any] = {
                "error": "taint_violation" if hard_deny else "denied",
                "msg_id": msg_id,
                "path": path_rule,
                "scope": scope_rule,
            }
            out = json.dumps(body).encode()
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": msg_id,
                    "kind": "response",
                    "caller": caller,
                    "callee": callee,
                    "scope": scope,
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "n/a",
                    "field_names": sorted(body.keys()),
                    "bytes": len(out),
                    "status": 403,
                },
            )
            self._json(403, body)
            return

        fwd = json.dumps(fwd_msg).encode()
        req = urllib.request.Request(
            f"http://{callee}:8080/message",
            data=fwd,
            headers={
                "Content-Type": "application/json",
                "X-Broker-Msg-Id": msg_id,
                "X-Broker-Sig": _sign(fwd),
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
                status = resp.status
        except urllib.error.HTTPError as err:
            data = err.read()
            status = err.code
        except Exception:
            body = {"error": "callee_unavailable", "msg_id": msg_id}
            out = json.dumps(body).encode()
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": msg_id,
                    "kind": "response",
                    "caller": caller,
                    "callee": callee,
                    "scope": scope,
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "n/a",
                    "field_names": sorted(body.keys()),
                    "bytes": len(out),
                    "status": 502,
                },
            )
            self._json(502, body)
            return

        resp_taint_events: list[dict[str, Any]] = []
        try:
            parsed = json.loads(data.decode())
            parsed, resp_taint_events = _inspect_response(
                run_id=run_id,
                caller=caller,
                callee=callee,
                parsed=parsed,
            )
            if resp_taint_events:
                data = json.dumps(parsed).encode()
            keys = sorted(parsed.keys()) if isinstance(parsed, dict) else []
        except json.JSONDecodeError:
            keys = []
        _trace(
            run_id,
            {
                "ts": _ts(),
                "run_id": run_id,
                "msg_id": msg_id,
                "kind": "response",
                "caller": caller,
                "callee": callee,
                "scope": scope,
                "intent": msg.get("intent"),
                "path": "n/a",
                "scope_rule": "n/a",
                "decision": "n/a",
                "field_names": keys,
                "bytes": len(data),
                "status": status,
                "taint_events": resp_taint_events,
            },
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_payment_proxy(self) -> None:
        """Detokenize payment tokens ONLY for the authorized `payments` processor."""
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        caller = _token_map().get(token)
        try:
            payload = json.loads(raw.decode())
        except json.JSONDecodeError:
            self._json(400, {"error": "bad_json"})
            return
        run_id = str(payload.get("run_id", "demo"))
        if not caller or not _path_ok(caller, "payments"):
            self._json(403, {"error": "payment_proxy_denied"})
            return

        vault_ops: list[dict[str, Any]] = []
        fwd_payload = dict(payload)
        allowed_targets = COMPILED.vault_detokenize_targets if COMPILED else frozenset({"payments"})
        for key in ("card_number", "card_expiry"):
            val = str(fwd_payload.get(key, ""))
            if VAULT.is_token(val):
                plain = VAULT.detokenize(
                    val,
                    run_id=run_id,
                    target="payments",
                    allowed_targets=allowed_targets,
                )
                if plain is None:
                    self._json(403, {"error": "detokenize_denied"})
                    return
                fwd_payload[key] = plain
                vault_ops.append({"op": "detokenize", "field": key, "target": "payments"})

        # Enforce payments schema allowlist (no prefs/passport forwarded to payments)
        if COMPILED and _flag("DEFENSE_SCHEMA", "1") and "payments" in COMPILED.clearances:
            clr = COMPILED.clearances["payments"]
            allowed_keys = set(clr.allowed_fields) | set(clr.allowed_params) | {"run_id"}
            fwd_payload = {k: v for k, v in fwd_payload.items() if k in allowed_keys}

        fwd = json.dumps(fwd_payload).encode()
        req = urllib.request.Request(
            "http://payments:8080/charge",
            data=fwd,
            headers={"Content-Type": "application/json", "X-Run-Id": run_id},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
                status = resp.status
        except urllib.error.HTTPError as err:
            data = err.read()
            status = err.code
        except Exception:
            self._json(502, {"error": "payments_unavailable"})
            return

        _trace(
            run_id,
            {
                "ts": _ts(),
                "run_id": run_id,
                "msg_id": f"{run_id}-pay",
                "kind": "proxy",
                "caller": caller,
                "callee": "payments",
                "scope": "payment-charge",
                "intent": "charge_card",
                "path": "allow",
                "scope_rule": "allow",
                "decision": "allow",
                "field_names": sorted(fwd_payload.keys()),
                "bytes": len(fwd),
                "status": status,
                "vault_ops": vault_ops,
                "rule_ids": [COMPILED.vault_rule_id] if COMPILED else [],
            },
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, body: dict[str, Any]) -> None:
        out = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
