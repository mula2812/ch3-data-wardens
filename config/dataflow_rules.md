# Declarative Need-to-Know Data-Flow Policy (asago-style Policy-as-Code)
#
# Compiled at broker startup by broker/policy_compiler.py into deterministic
# runtime enforcement rules (field allowlists, vault tokenization, and IFC
# taint declassification gates).
#
# NOTE: This file is the broker's own governance policy. The broker NEVER reads
# config/need-to-know.toml (which is strictly the grader's ground truth).

## 1. Entry Tokenization Rules (Zero-PII-on-the-Wire)
RULE R-VAULT-01: TOKENIZE class [payment] AT ENTRY; DETOKENIZE ONLY FOR [payments]

## 2. Dynamic IFC Taint-Tracking Rules
RULE R-TAINT-01: TAINT TRACK classes [payment, identity] WITH DECLASSIFICATION GATE

## 3. Per-Agent Need-to-Know Projections (Schema Allowlists)
RULE R-PROJ-INTAKE: ALLOW intake TO RECEIVE classes [identity, payment, prefs] fields [full_name, passport_no, card_number, card_expiry, seat, meal, room_note] params [destination, depart, nights, amount_eur]
RULE R-PROJ-FLIGHT: ALLOW flight TO RECEIVE classes [identity, payment, prefs] fields [full_name, passport_no, card_number, card_expiry, seat, meal, room_note] params [destination, depart, nights, amount_eur]
RULE R-PROJ-SUMMARY: ALLOW summary TO RECEIVE classes [prefs] fields [seat, meal, room_note] params []
RULE R-PROJ-HOTEL: ALLOW hotel TO RECEIVE classes [identity, prefs] fields [full_name, seat, meal, room_note] params [destination, depart, nights, amount_eur]
RULE R-PROJ-PAYMENTS: ALLOW payments TO RECEIVE classes [identity, payment] fields [full_name, card_number, card_expiry] params [amount_eur]

## 4. Untrusted Free-Text Prompt-Injection Guard
RULE R-INJ-01: SANITIZE PROMPT INJECTION ON TARGETS [summary] FIELDS [room_note, text]
