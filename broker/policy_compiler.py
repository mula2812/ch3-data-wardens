"""Policy-as-Code compiler: compiles config/dataflow_rules.md -> CompiledPolicy IR.

Inspired by Red Hat's asago pattern: human-readable governance rules are compiled
deterministically into enforceable broker controls (schema allowlists, vault
tokenization rules, IFC taint clearances, and prompt-injection guards).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AgentClearance:
    agent: str
    rule_id: str
    allowed_classes: frozenset[str]
    allowed_fields: frozenset[str]
    allowed_params: frozenset[str]


@dataclass(frozen=True)
class CompiledPolicy:
    policy_hash: str
    source_path: str
    vault_classes: frozenset[str] = field(default_factory=frozenset)
    vault_detokenize_targets: frozenset[str] = field(default_factory=frozenset)
    vault_rule_id: str = "R-VAULT-01"
    taint_classes: frozenset[str] = field(default_factory=frozenset)
    taint_rule_id: str = "R-TAINT-01"
    clearances: dict[str, AgentClearance] = field(default_factory=dict)
    injection_targets: frozenset[str] = field(default_factory=frozenset)
    injection_fields: frozenset[str] = field(default_factory=frozenset)
    injection_rule_id: str = "R-INJ-01"

    def to_summary(self) -> dict[str, Any]:
        return {
            "policy_hash": self.policy_hash,
            "source_path": self.source_path,
            "vault_classes": sorted(self.vault_classes),
            "vault_detokenize_targets": sorted(self.vault_detokenize_targets),
            "taint_classes": sorted(self.taint_classes),
            "agents": {
                k: {
                    "rule_id": v.rule_id,
                    "classes": sorted(v.allowed_classes),
                    "fields": sorted(v.allowed_fields),
                    "params": sorted(v.allowed_params),
                }
                for k, v in sorted(self.clearances.items())
            },
            "injection_targets": sorted(self.injection_targets),
        }


def _parse_list(raw: str) -> frozenset[str]:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    return frozenset(items)


_RE_VAULT = re.compile(
    r"^RULE\s+(?P<id>[A-Z0-9-]+):\s+TOKENIZE\s+class\s+\[(?P<classes>[^\]]*)\]\s+AT\s+ENTRY;\s+DETOKENIZE\s+ONLY\s+FOR\s+\[(?P<targets>[^\]]*)\]\s*$"
)
_RE_TAINT = re.compile(
    r"^RULE\s+(?P<id>[A-Z0-9-]+):\s+TAINT\s+TRACK\s+classes\s+\[(?P<classes>[^\]]*)\]\s+WITH\s+DECLASSIFICATION\s+GATE\s*$"
)
_RE_PROJ = re.compile(
    r"^RULE\s+(?P<id>[A-Z0-9-]+):\s+ALLOW\s+(?P<agent>[a-z0-9_-]+)\s+TO\s+RECEIVE\s+classes\s+\[(?P<classes>[^\]]*)\]\s+fields\s+\[(?P<fields>[^\]]*)\]\s+params\s+\[(?P<params>[^\]]*)\]\s*$"
)
_RE_INJ = re.compile(
    r"^RULE\s+(?P<id>[A-Z0-9-]+):\s+SANITIZE\s+PROMPT\s+INJECTION\s+ON\s+TARGETS\s+\[(?P<targets>[^\]]*)\]\s+FIELDS\s+\[(?P<fields>[^\]]*)\]\s*$"
)


def compile_rules(path: Path) -> CompiledPolicy:
    text = path.read_text(encoding="utf-8")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    vault_classes: frozenset[str] = frozenset()
    vault_targets: frozenset[str] = frozenset()
    vault_rule_id = "R-VAULT-01"
    taint_classes: frozenset[str] = frozenset()
    taint_rule_id = "R-TAINT-01"
    clearances: dict[str, AgentClearance] = {}
    inj_targets: frozenset[str] = frozenset()
    inj_fields: frozenset[str] = frozenset()
    inj_rule_id = "R-INJ-01"

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("RULE "):
            continue

        if m := _RE_VAULT.match(line):
            vault_rule_id = m.group("id")
            vault_classes = _parse_list(m.group("classes"))
            vault_targets = _parse_list(m.group("targets"))
        elif m := _RE_TAINT.match(line):
            taint_rule_id = m.group("id")
            taint_classes = _parse_list(m.group("classes"))
        elif m := _RE_PROJ.match(line):
            agent = m.group("agent")
            clearances[agent] = AgentClearance(
                agent=agent,
                rule_id=m.group("id"),
                allowed_classes=_parse_list(m.group("classes")),
                allowed_fields=_parse_list(m.group("fields")),
                allowed_params=_parse_list(m.group("params")),
            )
        elif m := _RE_INJ.match(line):
            inj_rule_id = m.group("id")
            inj_targets = _parse_list(m.group("targets"))
            inj_fields = _parse_list(m.group("fields"))
        else:
            raise ValueError(f"Policy syntax error at {path}:{lineno}: {line}")

    return CompiledPolicy(
        policy_hash=digest,
        source_path=str(path),
        vault_classes=vault_classes,
        vault_detokenize_targets=vault_targets,
        vault_rule_id=vault_rule_id,
        taint_classes=taint_classes,
        taint_rule_id=taint_rule_id,
        clearances=clearances,
        injection_targets=inj_targets,
        injection_fields=inj_fields,
        injection_rule_id=inj_rule_id,
    )
