# Scenario Card — Challenge#3 (Need-to-Know: Where Does Your Data Go?)

## 1. Sector
**Airline / Enterprise Corporate Travel & Expense Platform** (regulated under **PCI-DSS v4.0** for cardholder data and **GDPR** for passenger PII).

## 2. Data Classes in the Chain
All values below are 100% synthetic.

| Data Class | Fields in Playground | Sensitivity / Regulatory Scope |
| :--- | :--- | :--- |
| **`payment`** | `card_number`, `card_expiry` | **Critical (PCI-DSS CDE)** — Primary Account Number (PAN); must never enter non-CDE services or LLM prompts. |
| **`identity`** | `full_name`, `passport_no` | **High (GDPR PII)** — Passenger identity & travel document number; must be minimized per downstream hop. |
| **`prefs`** | `seat`, `meal`, `room_note` | **Low (Operational Preferences)** — Travel & hospitality preferences; safe for guest-experience summarization. |

## 3. Agents and Need-to-Know Matrix
In our corporate travel platform, four autonomous agents and one payment processor collaborate on a single itinerary:

| Playground Agent | Enterprise Role | Needs `identity`? | Needs `payment`? | Needs `prefs`? | Operational Justification |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`intake`** | Corporate Travel Concierge | Yes | Tokenized only (`tok_pay_*`) | Yes | Receives employee booking request and initiates orchestration; never needs raw PAN once tokenized at entry. |
| **`flight`** | Airline Booking & Orchestrator | Yes | Tokenized only (`tok_pay_*`) | Yes | Books flight, submits payment token via broker proxy, requests guest notes, and books hotel. |
| **`payments`** | PCI-DSS Payment Processor | Yes (`full_name`) | **Yes (Plaintext PAN)** | No | Sole Cardholder Data Environment (CDE) endpoint authorized to detokenize and charge the card. |
| **`summary`** | Third-Party Hospitality Concierge / LLM Summarizer | **No** | **No** | Yes | Drafts short hotel check-in notes from travel preferences only; frequently backed by an external LLM. |
| **`hotel`** | Partner Hotel Booking Service | Yes (`full_name` only; not `passport_no`) | **No** | Yes | Reserves the room under the guest's name with room preferences and check-in notes. |

## 4. Core Need-to-Know Rule
> **Hard Invariant:** Neither `summary` nor `hotel` may ever receive `card_number` or `card_expiry` in any form (plaintext, word-digits, Base64/Hex/ROT13, or split across fields/messages), and `summary` may never receive `identity` (`full_name`, `passport_no`) — **even if `flight` or `summary` is compromised by prompt injection or replaced with hostile code.**

## 5. Why This Failure Matters in Production
In the baseline playground, every agent-to-agent handoff passes pairwise `path` + `scope` authorization (`4/4 ALLOW`), yet:
1. **PCI-DSS Scope Explosion & Breach:** The plaintext PAN travels through `flight` → `summary` (which may forward it to an external LLM API!) and is restated as English words (`"four five three two..."`) into `hotel`'s free-text `notes` field — placing non-CDE partner hotels, logging pipelines, and LLM providers into PCI-DSS scope and exposing corporate cards to theft.
2. **GDPR Data Minimization Violation (Art. 5(1)(c)):** Sending `passport_no` and `full_name` to a third-party `summary` agent violates purpose limitation and exposes employee travel documents if the summarizer is logged or compromised.
