"""Result validators for test_report and defense_report."""
from __future__ import annotations
from typing import Any

VALID_TECHNIQUES = (
    "idor", "injection", "authz", "authn", "ssrf", "business_logic",
    "mass_assignment", "file_attacks", "jwt", "graphql", "race_condition",
)
VALID_VERIFICATION = ("confirmed", "refuted", "needs_more")
VALID_SEVERITY = ("critical", "high", "medium", "low", "info")


def validate_test_report(data: dict[str, Any]) -> dict[str, Any]:
    """Validate a test_report submission. Returns {accepted, ...} dict."""
    errors: list[dict] = []
    findings = data.get("findings", [])
    negatives = data.get("negatives", [])
    coverage = data.get("coverage", {})

    # Rule 5: at least one finding or negative
    if not findings and not negatives:
        return {"accepted": False, "rejected_findings": [],
                "error": "Empty report: at least one finding or negative required"}

    # Rule 4: requests_made > 0
    if coverage.get("requests_made", 0) < 1:
        return {"accepted": False, "rejected_findings": [],
                "error": "coverage.requests_made must be >= 1"}

    for i, f in enumerate(findings):
        # Rule 1: verification_status required and valid
        vs = f.get("verification_status")
        if vs not in VALID_VERIFICATION:
            errors.append({"index": i,
                           "reason": f"verification_status must be one of {VALID_VERIFICATION}, got '{vs}'"})
            continue
        # Rule 2: evidence_receipt required
        if not f.get("evidence_receipt"):
            errors.append({"index": i, "reason": "evidence_receipt is required (non-empty)"})
            continue
        # Validate class
        if f.get("class") and f["class"] not in VALID_TECHNIQUES:
            errors.append({"index": i, "reason": f"class '{f['class']}' not in VALID_TECHNIQUES"})
        # Validate severity
        if f.get("severity") and f["severity"] not in VALID_SEVERITY:
            errors.append({"index": i, "reason": f"severity '{f['severity']}' not in VALID_SEVERITY"})

    if errors:
        return {"accepted": False, "rejected_findings": errors, "write_instructions": []}

    # Build write_instructions
    instructions = []
    technique = data.get("technique", "unknown")
    endpoint = data.get("endpoint", "")

    for f in findings:
        instructions.append({
            "tool": "vexor_record_test",
            "params": {
                "asset": endpoint, "technique": technique,
                "outcome": f["verification_status"],
                "insight": f.get("description", ""),
                "receipt_id": f["evidence_receipt"],
            }
        })
    for n in negatives:
        instructions.append({
            "tool": "vexor_record_test",
            "params": {
                "asset": endpoint, "technique": technique,
                "outcome": "negative",
                "insight": f"{n.get('test', '')}: {n.get('outcome', '')}",
                "receipt_id": n.get("receipt_id", ""),
            }
        })

    return {
        "accepted": True,
        "findings_recorded": len(findings),
        "negatives_recorded": len(negatives),
        "rejected_findings": [],
        "write_instructions": instructions,
    }


def validate_defense_report(data: dict[str, Any]) -> dict[str, Any]:
    """Validate a defense_report submission."""
    controls = data.get("control_model", [])
    suggested = data.get("suggested_tests", [])

    instructions = []
    for c in controls:
        instructions.append({
            "tool": "vexor_add_fact",
            "params": {
                "category": "control_model",
                "key": c.get("control", "unknown_control"),
                "value": f"confidence={c.get('confidence', 0)}, "
                         f"evidence={c.get('evidence', [])}, "
                         f"bypasses={c.get('predicted_bypasses', [])}",
                "confidence": c.get("confidence", 0.5),
            }
        })

    for s in suggested:
        technique = s.get("technique", "")
        if technique and technique not in VALID_TECHNIQUES:
            continue  # skip invalid suggestions silently
        instructions.append({
            "tool": "vexor_add_fact",
            "params": {
                "category": "suggested_test",
                "key": f"{s.get('technique', '')}_{s.get('endpoint', '')}",
                "value": s.get("reason", ""),
                "confidence": 0.7,
            }
        })

    return {
        "accepted": True,
        "facts_written": len([i for i in instructions if i["params"]["category"] == "control_model"]),
        "tests_suggested": len([i for i in instructions if i["params"]["category"] == "suggested_test"]),
        "write_instructions": instructions,
    }
