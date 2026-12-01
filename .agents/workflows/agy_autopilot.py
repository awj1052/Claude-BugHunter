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
        "focus": "Review authentication checks, object-level authorization, session/JWT handling, and role boundaries.",
    },
    {
        "name": "input-validation",
        "skills": "hunt-sqli, hunt-nosqli, hunt-xss, hunt-ssti, hunt-rce",
        "focus": "Review database query parameterization, template/HTML escaping, and input sanitization.",
    },
    {
        "name": "server-side-and-files",
        "skills": "hunt-ssrf, hunt-lfi, hunt-open-redirect, hunt-file-upload",
        "focus": "Review outbound URL handling, file path validation, redirect allowlists, and upload checks.",
    },
    {
        "name": "api-and-browser-controls",
        "skills": "hunt-api-misconfig, hunt-cors, hunt-csrf, hunt-source-leak",
        "focus": "Review CORS policy, CSRF protections on state-changing routes, error handling, and GraphQL/REST config.",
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


phase("1. Route & Config Inventory")
log(f"Target: {target} | Mode: {mode}")

recon_prompt = f"""Perform a defensive route and configuration inventory for the authorized local service at {target}.
Mode: {mode}
Source directory (if local): {source_dir or 'none'}

Rules:
- Stay strictly on {target}. Do not access external hosts.
- Inspect local routes, auth middleware, input validation, and config in source_dir if provided.
- Use run_command with curl to check live endpoint responses, headers, and OpenAPI/health routes on {target}.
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
    role="Route & Config Mapper",
)
log("Inventory complete.")

phase("2. Parallel Security Review")


async def hunt_track(track):
    prompt = f"""Perform a defensive security code and endpoint review of {target} for track '{track['name']}'.
Reference checklists (if installed): {track['skills']}.
Focus: {track['focus']}
Mode: {mode}

Discovered endpoints and stack:
{json.dumps(surface, ensure_ascii=False, indent=2)}

Rules:
- Stay strictly on {target}.
- Verify behavior safely with curl via run_command and by reading local source code.
- Only report concrete issues you observed in code or HTTP responses (include exact endpoint, curl verification command, status code, and remediation).
- {FINISH_RULE}
"""
    try:
        result = await run_agent_safe(
            prompt=prompt,
            schema={"type": "string"},
            role=f"Review: {track['name']}",
        )
        return {"track": track["name"], "status": "ok", "findings": result}
    except Exception as exc:
        return {"track": track["name"], "status": "error", "error": str(exc), "findings": "[]"}


raw_findings = await parallel(tracks, hunt_track)
log(f"Completed {len(raw_findings)} parallel review tracks.")

phase("3. Verification & Triage")
validate_prompt = f"""Verify the candidate security issues below for the authorized local service at {target}.
Apply the 7-Question Gate (triage-validation):
1. Is it reproducible on {target} with a standalone curl command or verified in source code?
2. Is the risk concrete and non-theoretical?
3. Could this be intended behavior or a false positive?
4. Re-check with run_command or source inspection if any item is ambiguous.

Candidate issues:
{json.dumps(raw_findings, ensure_ascii=False, indent=2)}

Return only CONFIRMED issues (with severity: Critical/High/Medium/Low, exact verification command, observed evidence, and fix recommendation) and list rejected false positives separately.
{FINISH_RULE}
"""
validated = await run_agent_safe(
    prompt=validate_prompt,
    schema={"type": "string"},
    role="Triage Verifier",
)
log("Verification complete.")

phase("4. Report")
report_prompt = f"""Produce the final defensive security assessment report for {target} (mode: {mode}).
Include:
- Executive summary (counts by severity)
- Confirmed issues (title, severity, affected endpoint, root cause, verification command, remediation)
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
