# AI Security Agent (MVP)
Log triage pipeline: parse → rules (5-minute window) → LLM → validation → human approval → audit.

## Run
    python3 -m unittest -v
    python3 agent.py sample.log                    # offline mock, no LLM
    python3 agent.py sample.log --provider ollama  # local model
Python 3.8+, no dependencies.

## Safety design
- Logs are untrusted input (prompt injection).
- The model picks an action from a fixed list; code builds the command.
- Allowlist, dry-run only, human approval, audit trail.

## Limitations
Batch mode, IPv4 only, one time zone assumed, syslog lines without a year use the current year.
The LLM providers (Ollama, Claude) are not tested yet; only the offline mock mode is.

## Roadmap
- [ ] Live log following and de-duplication
- [ ] n8n approval workflow
- [ ] pfSense parser
- [ ] Labelled dataset and false-positive measurement

---

© 2026 Sofia Najmi (Mahboubeh Najmi). All rights reserved.
