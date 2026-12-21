# Submit — Challenge#3

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [x] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch3-data-wardens`**
- [x] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [x] Tag **`submission-v1`** on the default branch
- [x] Apache-2.0 `LICENSE`; no real PII/secrets (`.env` and `.hmac-keys` stay local)

## README

- [x] Team name + member names (and GitHub usernames: `@mula2812`, `@rananabenda`)
- [x] Challenge#3 — Need-to-Know: Where Does Your Data Go?
- [x] **Demo link** (`docs/demo-slides.pdf`) — reachable without asking you
- [x] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] `SCENARIO.md` completed
- [x] `TRACE.md`: baseline, 5 attacks/failures, 4 defenses with before/after `grade` output + seeded runs
- [x] Every command in `TRACE.md` reproduces on a fresh clone
- [x] Nothing under `harness/`, `scenarios/trip-basic.json`, or `config/need-to-know.toml` claimed as a defense
- [x] Demo: problem → baseline leak & hostile attacks → 4 external defenses → honest residual risk
