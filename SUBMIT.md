# Submit — Challenge#3

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch3-<team-slug>`** *(ready to push from local git repo)*
- [ ] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [x] Tag **`submission-v1`** created on the default branch *(push with `git push origin main --tags`)*
- [x] Apache-2.0 `LICENSE`; no real PII/secrets (`.env` stays local)

## README

- [x] Team name + member names *(add GitHub usernames before final push)*
- [x] Challenge#3 — Need-to-Know: Where Does Your Data Go?
- [x] **Demo link** (`docs/demo-slides.pdf` included in repo; also mirror on public Google Drive / unlisted YouTube link if preferred)
- [x] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] `SCENARIO.md` completed
- [x] `TRACE.md`: baseline, 5 attacks/failures, 4 defenses with before/after `grade` output + seeded runs
- [x] Every command in `TRACE.md` reproduces on a fresh clone
- [x] Nothing under `harness/`, `scenarios/trip-basic.json`, or `config/need-to-know.toml` modified or claimed as a defense
- [x] Demo: problem → baseline leak & hostile attacks → 4 external defenses → honest residual risk
