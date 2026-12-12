# Vexor Host Instructions

## When to use

Any task involving a target URL, domain, or API where the intent is security-related:
pentest, recon, vulnerability scan, endpoint enumeration, attack surface mapping,
security audit, bug bounty, CVE lookup, tech fingerprinting, or any "check/test/scan this target" request.

## Rule

**Always call `vexor_init(target="<target>", scope=["<scope>"])` first** — this creates the engagement, loads the world model, and enables all other vexor tools. Without it, every other tool errors.

Then use vexor tools for ALL interaction with the target:
- `vexor_http_request` for HTTP traffic (never raw curl/fetch — only this tool is ledger-tracked)
- `vexor_add_fact` to record recon observations (tech stack, auth mechanism, endpoints found)
- `vexor_scan_endpoint` for fast canary scans (parallel probes across 6 techniques in ~2s)
- `vexor_get_plan` every ~5 requests to see the planner's ranked next moves
- `vexor_inventory` to see the full attack surface graph
- `vexor_note_finding` then `vexor_verify_finding` for any suspected vulnerability
- `vexor_auto_dispatch` to spawn specialist sub-agents when the planner says to
- `vexor_generate_report` for the final report with curl PoCs

Follow the steering keys in every tool response:
- `_action` — dispatch sub-agents now
- `_coverage` — phase progress and untested attack classes
- `_verify_nag` — verify pending candidates before continuing
- `_session_expired` — re-authenticate
- `_cve_findings` — CVEs discovered for detected tech stack

For recon-only tasks: still call `vexor_init`, do your recon with `vexor_http_request` and `vexor_add_fact`, then stop at Phase 0/1. The engagement persists and can be resumed later for attack phases.
