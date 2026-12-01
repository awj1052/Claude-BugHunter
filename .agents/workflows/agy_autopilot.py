"""AGY-native autonomous hunt workflow (equivalent to /autopilot).

Runs 4 phases via AGY's run_workflow primitives:
  1. Recon & surface mapping
  2. Parallel vulnerability-class hunting
  3. Adversarial 7-Question Gate validation
  4. Final report synthesis
"""
import json

target = args.get("target", "").strip()
if not target:
    raise ValueError("args['target'] is required (e.g. 'http://localhost:3000')")

mode = args.get("mode", "wapt")
source_dir = args.get("source_dir", "")

DEFAULT_TRACKS = [
    {
        "name": "auth-and-access",
        "skills": "hunt-auth-bypass, hunt-idor, hunt-session, hunt-jwt-crypto",
        "focus": "Authentication bypass, broken object-level authorization (IDOR), session/JWT flaws, privilege escalation.",
    },
    {
        "name": "injection",
        "skills": "hunt-sqli, hunt-nosqli, hunt-xss, hunt-ssti, hunt-rce",
        "focus": "SQL/NoSQL injection, reflected/stored/DOM XSS, SSTI, command injection.",
    },
    {
        "name": "server-side-and-files",
        "skills": "hunt-ssrf, hunt-lfi, hunt-open-redirect, hunt-file-upload",
        "focus": "SSRF, path traversal/LFI, open redirects, unsafe file upload.",
    },
    {
        "name": "api-and-browser-controls",
        "skills": "hunt-api-misconfig, hunt-cors, hunt-csrf, hunt-source-leak",
        "focus": "CORS misconfiguration, CSRF on state-changing routes, verbose errors/secret leaks, GraphQL/REST misconfig.",
    },
]

tracks = args.get("tracks") or DEFAULT_TRACKS

FINISH_RULE = (
    "MANDATORY COMPLETION RULE: When you are done, you MUST call the `finish` tool "
    "with the final result matching the required schema. Do NOT end with plain text only — "
    "ending without calling `finish` fails the workflow."
)


async def run_agent_safe(prompt, schema, role, retries=2):
    """Run an agent, keeping context on retry so it can immediately call `finish`."""
    a = agent(role=role)
    last_err = None
    try:
        for attempt in range(retries + 1):
            try:
                turn_prompt = (
                    prompt
                    if attempt == 0
                    else (
                        "STOP. Do not run any more tools or output plain text. "
                        "Call the `finish` tool RIGHT NOW with the result from your previous turn."
                    )
                )
                return await a(turn_prompt, schema)
            except Exception as exc:
                last_err = exc
                log(f"[{role}] attempt {attempt + 1} failed: {exc}")
        raise last_err
    finally:
        del a


phase("1. Recon & Surface Mapping")
log(f"Target: {target} | Mode: {mode}")

recon_prompt = f"""Recon and map the attack surface of {target}.
Mode: {mode}
Source directory (if local): {source_dir or 'none'}

Rules:
- Stay strictly on {target}. Do not probe external hosts.
- Use run_command with curl to probe live endpoints, headers, robots.txt, openapi/swagger, and response behavior.
- If source_dir is provided and exists, inspect routes, auth middleware, input handling, and config.
- {FINISH_RULE}
"""
recon_schema = {
    "type": "object",
    "properties": {
        "tech_stack": {"type": "array", "items": {"type": "string"}},
        "endpoints": {"type": "array", "items": {"type": "string"}},
        "priority_targets": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "string"},
    },
    "required": ["tech_stack", "endpoints", "priority_targets"],
}
surface = await run_agent_safe(
    prompt=recon_prompt,
    schema=recon_schema,
    role="Recon & Surface Mapper",
)
log("Recon complete.")

phase("2. Parallel Vulnerability Hunt")


async def hunt_track(track):
    prompt = f"""You are hunting {target} for track '{track['name']}'.
Relevant skills to consult (if installed): {track['skills']}.
Focus: {track['focus']}
Mode: {mode}

Discovered surface:
{json.dumps(surface, ensure_ascii=False, indent=2)}

Rules:
- Stay strictly on {target}.
- Test with concrete curl commands via run_command.
- Only report findings where you observed an actual vulnerable response (include exact curl command, status code, and response snippet).
- {FINISH_RULE}
"""
    try:
        result = await run_agent_safe(
            prompt=prompt,
            schema={"type": "string"},
            role=f"Hunt: {track['name']}",
        )
        return {"track": track["name"], "status": "ok", "findings": result}
    except Exception as exc:
        return {"track": track["name"], "status": "error", "error": str(exc), "findings": "[]"}


raw_findings = await parallel(tracks, hunt_track)
log(f"Completed {len(raw_findings)} parallel hunt tracks.")

phase("3. Validation (7-Question Gate)")
validate_prompt = f"""Act as an adversarial triage verifier for {target}.
Review the candidate findings below and apply the 7-Question Gate (triage-validation skill):
1. Is it reproducible with a standalone curl command?
2. Is the impact concrete and non-theoretical?
3. Could this be intended behavior or a false positive?
4. Re-verify with run_command if any claim is ambiguous.

Candidate findings:
{json.dumps(raw_findings, ensure_ascii=False, indent=2)}

Return only CONFIRMED findings (with severity: Critical/High/Medium/Low, exact curl PoC, and observed evidence) and list any rejected false positives separately.
{FINISH_RULE}
"""
validated = await run_agent_safe(
    prompt=validate_prompt,
    schema={"type": "string"},
    role="Adversarial Verifier",
)
log("Validation complete.")

phase("4. Report")
report_prompt = f"""Produce the final security assessment report for {target} (mode: {mode}).
Include:
- Executive summary (counts by severity)
- Confirmed findings (title, severity, affected endpoint, root cause, curl PoC, remediation)
- Rejected / non-issue observations (brief)

Validated data:
{validated}

{FINISH_RULE}
"""
report = await run_agent_safe(
    prompt=report_prompt,
    schema={"type": "string"},
    role="Report Writer",
)
print(report)
