---
name: agy-hunt
description: >-
  AGY-native orchestration for Claude-BugHunter (replaces Claude Code's /hunt,
  /autopilot, /recon, /validate, /triage, and /report slash commands). Use when
  the user wants to run a structured or autonomous security hunt on a target URL
  (including localhost web servers), fan out parallel vulnerability checks, or
  run the full recon -> rank -> hunt -> 7-Question Gate validate -> report loop
  inside Google Antigravity.
---

# AGY Hunt Orchestrator

This skill brings Claude-BugHunter's `/hunt` and `/autopilot` orchestration loop
to Google Antigravity (AGY) using native AGY tools (`run_workflow`,
`invoke_subagent`, `run_command`, and the 85 installed `hunt-*` skills).

## Safety & Scope Gate (Always First)

1. Confirm the target is authorized:
   - Localhost / loopback (`http://localhost:*`, `http://127.0.0.1:*`), or
   - A target the user owns / has explicit authorization to test, or
   - A deliberately vulnerable practice app (Juice Shop, DVWA, testphp.vulnweb.com).
2. Stay strictly within the stated target host/port. Never pivot to external hosts.

## Two Execution Modes

### Mode A — Direct / Subagent Hunt (Recommended & Default for `localhost`)
Run the 4-phase loop directly in the current conversation using `read_file`,
`run_command` (`curl`), and optionally `invoke_subagent` (no `run_workflow` /
`finish`-tool requirement):

1. **Recon & Surface Map**:
   - If source code is in the workspace, inspect routes, auth middleware, DB queries,
     template rendering, and file/URL handling.
   - Probe live endpoints with `curl` via `run_command`.
   - Classify endpoints using `python C:/playground/Claude-BugHunter/scripts/cbh.py classify "<url>"` (if available).
2. **Targeted Skill-Driven Hunt**:
   - Load the matching `hunt-*` skill(s) (e.g., `hunt-idor`, `hunt-auth-bypass`,
     `hunt-sqli`, `hunt-xss`, `hunt-ssrf`, `hunt-api-misconfig`).
   - Run curl-first probes against the target, capturing exact HTTP requests and responses.
3. **7-Question Gate Validation**:
   - Load `triage-validation` and verify every candidate finding is reproducible,
     not a false positive, and has concrete impact.
4. **Report**:
   - Load `report-writing` (or `redteam-report-template`) and produce a concise
     remediation-ready summary with exact `curl` PoCs.

### Mode B — Parallel Workflow (`run_workflow`, Optional)
Only use when the user explicitly asks for `run_workflow` / `agy_autopilot.py`:

Run `run_workflow` with `ScriptPath` pointing to
`C:/playground/Claude-BugHunter/.agents/workflows/agy_autopilot.py` and `Args`:

```json
{
  "target": "http://localhost:3000",
  "mode": "wapt",
  "source_dir": "."
}
```

- `target`: Base URL to test (required).
- `mode`: `"wapt"` (broad OWASP coverage) or `"redteam"` (critical/high impact + chains).
- `source_dir`: Optional path to local source code for hybrid white-box + black-box recon.

The workflow executes 4 phases:
1. **Recon**: Maps endpoints, tech stack, and candidate parameters.
2. **Parallel Hunt**: Fans out specialized agents across auth/IDOR, injection (SQLi/XSS/SSTI), SSRF/LFI/redirect, and API/CORS/CSRF.
3. **Validate**: Runs an adversarial verifier against candidate findings using the 7-Question Gate.
4. **Report**: Consolidates confirmed findings and exact `curl` PoCs.

If `run_workflow` fails because a child agent repeatedly omits `finish`, fall back
immediately to **Mode A** (running `invoke_subagent` / `run_command` directly in
this conversation without `run_workflow`).
