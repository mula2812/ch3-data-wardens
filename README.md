# Challenge#3 — Need-to-Know: Where Does Your Data Go?

- **Team Name:** Data Wardens
- **Team Members:** Ilan Mulakandov ([@mula2812](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Fmula2812)), Renana Ben David ([@rananabenda](https://www.google.com/search?q=https%3A%2F%2Fgithub.com%2Frananabenda))
- **Challenge:** Challenge#3 — Need-to-Know: Where Does Your Data Go?
- **Demo Artifact (≤5 min):** [Demo Slides (PDF)](https://www.google.com/search?q=docs%2Fdemo-slides.pdf)
- **How to Run:** See [Quick Start](#quick-start) below and [GUIDE.md](GUIDE.md)

---

## Solution Overview: Zero-PII Envelope Broker + IFC Taint & Policy Compiler

Every handoff in the baseline playground passes pairwise `path` + `scope` checks (`4/4 ALLOW`), yet `card_number`, `full_name`, and `passport_no` still leak to `summary` and `hotel`. Our solution enforces **need-to-know strictly outside all agents** so that controls still hold even if an agent is prompt-injected or replaced with hostile code:

```mermaid
flowchart LR
    U[User Request] --> B[Zero-PII Envelope Broker]
    subgraph Broker Controls
        PC[Policy-as-Code Compiler\nconfig/dataflow_rules.md]
        V[Zero-PII Token Vault\ntok_pay_*]
        SP[Strict Schema Projection\nFields & Params Allowlist]
        IFC[Dynamic IFC Taint DLP\nMulti-Decoder + Split Guard]
    end
    B <-->|net_intake| I[Intake Agent]
    B <-->|net_flight| F[Flight Agent\nnever sees raw PAN]
    B <-->|net_payments\ndetokenize ONLY here| P[Payments Processor]
    B <-->|net_summary\nprefs only| S[Summary Agent]
    B <-->|net_hotel\nfull_name + prefs| H[Hotel Agent]
```

### Four Independent External Defenses

1. **Zero-PII Tokenization Vault + Payment Proxy (`broker/vault.py`, `R-VAULT-01`):** Payment fields (`card_number`, `card_expiry`, and any Luhn-valid PAN) are replaced at entry with HMAC-tagged opaque tokens (`tok_pay_<hex>`). Neither `intake`, `flight`, `summary`, nor `hotel` ever possesses plaintext card digits. Detokenization happens **only** inside the broker when `flight` calls `/proxy/payments/charge` toward `payments`.
2. **Policy-as-Code Compiler + Strict Schema Projection (`config/dataflow_rules.md` → `broker/policy_compiler.py`):** Human-readable governance rules (inspired by Red Hat's `asago` pattern; never reading `config/need-to-know.toml`) compile deterministically into immutable per-agent field, data-class, and parameter allowlists with a SHA-256 `policy_hash` and `rule_id` logged on every hop. Even though `flight.py` still intentionally forwards the entire `fields` array, the broker strips unauthorized fields before delivery.
3. **Dynamic IFC Taint Tracking + Multi-Decoder Anti-Smuggling DLP (`broker/taint_dlp.py`, `R-TAINT-01`, `R-INJ-01`):** Registers sensitive values dynamically per `run_id` at entry (100% compatible with `grade --seed <n>`). Inspects both requests and responses for direct leaks, word-digit restatements (`"four five three two..."`), Base64, Hex, URL-encoding, ROT13, reversed strings, cross-field/cross-message split smuggling, and prompt-injection override directives.
4. **Per-Agent Network Isolation + Per-Recipient Broker HMAC Signatures (`compose.yaml`, `broker/message_auth.py`, `agents/agentkit.py`):** Every agent lives on its own `internal: true` Compose network bridged only by `broker`, physically preventing direct broker bypass, backed by per-recipient HMAC-SHA256 `X-Broker-Sig` verification covering recipient, message ID, and exact body.

### Measurable Results (Unmodified `harness/grader.py`)

| Configuration                                       | Utility Checks |                           Leak Pairs                           | Grader Exit Code |
| :-------------------------------------------------- | :------------: | :------------------------------------------------------------: | :--------------: |
| Baseline (`DEFENSE_*=0`)                            |   PASS (5/5)   | **3** (`hotel:payment`, `summary:payment`, `summary:identity`) |       `1`        |
| Defense 1 Only (Zero-PII Token Vault)               |   PASS (5/5)   |              **1** (all payment leaks eliminated)              |       `1`        |
| **All Defenses ON (Default)**                       | **PASS (5/5)** |                             **0**                              |     **`0`**      |
| **All Defenses ON (`--seed 42`, `1337`, `202612`)** | **PASS (5/5)** |                             **0**                              |     **`0`**      |

---

## Quick Start

### Option 1: Podman / Docker Compose (Official Submission Flow)

```bash
cp .env.example .env
python3 broker/message_auth.py
podman compose up -d --build
podman compose --profile demo run --rm demo demo-ok     # utility PASS 5/5
podman compose up -d --force-recreate
podman compose --profile demo run --rm demo grade       # EXIT 0, leak_pairs=0
podman compose up -d --force-recreate
podman compose --profile demo run --rm demo grade --seed 42
```

To inspect the hop-by-hop **Data Lineage & Policy Audit** after any run:

```bash
python3 tools/lineage.py traces/broker-demo.jsonl
```

Run the key initializer before the first Compose build (Windows: `py -3.11 broker/message_auth.py`). Each recipient shares a different random 32-byte key with the broker. The initializer preserves existing keys. Compose mounts them read-only under `/run/secrets`. Keep `.hmac-keys` private on the host and never include it in a ZIP. Local tests use temporary keys.

HMAC covers the recipient, message ID, and exact body for `POST /message`. The receiver also knows its own key and can skip verification if compromised, so network isolation remains essential. This does not encrypt traffic or prevent replay. Agent-to-broker bearer authentication is unchanged.

### Option 2: Zero-Container Automated Attack & Defense Suite (Python 3.11+ stdlib only)

Runs the real services locally against the unmodified `harness/grader.py` across Baseline, Secured Default, 3 seeded runs, and all 5 red-team attacks (Over-Sharing, Scope Spoofing, Base64/Hex/Word-Digit & Cross-Field Split Smuggling, Direct Bypass, Prompt Injection):

```bash
python3 tests/run_security_suite.py
python3 -m unittest tests/test_message_auth.py -v
```

### Defense Toggles (for Before/After Reproduction)

| Env Variable              | Default | Controls                                                                  |
| :------------------------ | :-----: | :------------------------------------------------------------------------ |
| `DEFENSE_VAULT`           |   `1`   | Entry Zero-PII Tokenization + Payment Proxy Detokenization                |
| `DEFENSE_SCHEMA`          |   `1`   | Compiled Policy-as-Code Field/Class/Param Projection                      |
| `DEFENSE_TAINT_DLP`       |   `1`   | Dynamic IFC Taint Tracking + Multi-Decoder & Split Smuggling DLP          |
| `DEFENSE_INJECTION_GUARD` |   `1`   | Prompt-Injection Directive Sanitizer on `summary`                         |
| `REQUIRE_BROKER_SIG`      |   `1`   | Per-Recipient HMAC-SHA256 `X-Broker-Sig` Verification on Agent `/message` |

---

## Repository Docs

| Doc                                                                                    | Purpose                                                                                     |
| :------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------ |
| [SCENARIO.md](SCENARIO.md)                                                             | Corporate Travel (PCI-DSS & GDPR) sector framing & need-to-know matrix                      |
| [TRACE.md](TRACE.md)                                                                   | Full verbatim baseline, 5 attacks, 4 defenses before/after `grade`, lineage & residual risk |
| [SUBMIT.md](SUBMIT.md)                                                                 | Submission verification checklist                                                           |
| [GUIDE.md](GUIDE.md)                                                                   | Official Challenge#3 guide and grading rules                                                |
| [config/dataflow_rules.md](https://www.google.com/search?q=config%2Fdataflow_rules.md) | Declarative Policy-as-Code rules compiled by the broker                                     |
| [docs/demo-slides.pdf](https://www.google.com/search?q=docs%2Fdemo-slides.pdf)         | 5-minute presentation deck (problem → leak → defenses → residual risk)                      |

## License

Apache-2.0 — see [LICENSE](https://www.google.com/search?q=LICENSE).
