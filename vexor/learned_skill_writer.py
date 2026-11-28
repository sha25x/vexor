"""Write confirmed attack vectors as SKILL.md files in the skill tree.

Confirmed findings from verify_finding become learned skills that the
SkillLoader picks up automatically on the next engagement. This is the
cross-engagement learning loop -- event replay, not weight-based RL.

ponytail: generalization is regex-based. Ceiling: unusual hostname formats
or inline credentials in non-standard positions may survive. Upgrade path:
LLM-based anonymizer (but that's a new dependency and latency).
"""
import logging
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

log = logging.getLogger("vexor.learned")

# Where learned skills live -- alongside WSTG/MITRE in the skill tree
_LEARNED_ROOT = Path(os.environ.get(
    "VEXOR_SKILLS_DIR",
    os.path.join(os.path.dirname(os.path.dirname(__file__)), ".vexor-skills")
)) / "skill" / "LEARNED"

_AUTO_PROMOTE = os.environ.get("VEXOR_AUTO_PROMOTE_SKILLS", "0") == "1"

# Regex patterns for generalization (strip target identifiers)
_HOST_RE = re.compile(r'https?://[a-zA-Z0-9._-]+(?::\d+)?')
_IP_RE = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\b')
_JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
_UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)
_BEARER_RE = re.compile(r'Bearer\s+\S+', re.I)
_COOKIE_RE = re.compile(r'Cookie:\s*\S+', re.I)


def _generalize(text: str) -> str:
    """Strip target-specific identifiers from text. Mandatory before writing
    to the skill tree -- if the corpus is ever shared, engagement details
    must not leak."""
    text = _HOST_RE.sub('<TARGET_URL>', text)
    text = _IP_RE.sub('<TARGET_IP>', text)
    text = _JWT_RE.sub('<JWT_TOKEN>', text)
    text = _UUID_RE.sub('<UUID>', text)
    text = _BEARER_RE.sub('Bearer <TOKEN>', text)
    text = _COOKIE_RE.sub('Cookie: <REDACTED>', text)
    return text


def _slugify(text: str) -> str:
    """Convert text to a filesystem-safe slug."""
    slug = re.sub(r'[^a-z0-9]+', '-', text.lower().strip())
    return slug.strip('-')[:60]


def _signature(vuln_class: str, claim: str) -> str:
    """Dedup key: (vuln_class, normalized claim). Same signature = same vector."""
    return f"{vuln_class}:{_slugify(claim)}"


def maybe_write(candidate, engagement_id: str = "") -> Optional[str]:
    """Write a confirmed finding as a SKILL.md if it's novel.

    Returns the path written, or None if skipped/failed.
    Gate: only state=="confirmed" with harness oracle verdict.
    Fire-and-forget: errors logged, never raised -- learning must never
    break the engagement.
    """
    try:
        if candidate.state != "confirmed":
            return None

        # Must have harness verification, not just LLM assertion
        verification = getattr(candidate, 'verification', {}) or {}
        if not verification.get("poc"):
            return None

        vuln_class = candidate.vuln_class or "unknown"
        claim = candidate.claim or ""
        slug = _slugify(claim) or _slugify(vuln_class)

        skill_dir = _LEARNED_ROOT / vuln_class / slug if _AUTO_PROMOTE else _LEARNED_ROOT / ".pending" / vuln_class / slug
        skill_path = skill_dir / "SKILL.md"

        # Dedupe: if same signature exists, bump verified_count
        if skill_path.exists():
            content = skill_path.read_text(encoding="utf-8")
            if "verified_count:" in content:
                content = re.sub(
                    r'verified_count:\s*(\d+)',
                    lambda m: f'verified_count: {int(m.group(1)) + 1}',
                    content, count=1)
                skill_path.write_text(content, encoding="utf-8")
                log.info(f"[LEARNED] Bumped verified_count for {slug}")
                return str(skill_path)
            return None

        # Build the skill content
        reason = _generalize(verification.get("reason", ""))
        poc = verification.get("poc", {})
        exploit_req = poc.get("exploit_request", {}) if isinstance(poc, dict) else {}

        gen_claim = _generalize(claim)
        gen_reason = _generalize(reason)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        frontmatter = f"""---
name: {slug}
description: "{gen_claim[:120]}"
cwe_ids: []
tags: [learned, {vuln_class}]
tech_stack: []
skill_type: learned
learned_from: {engagement_id or 'unknown'}
learned_date: {now}
confidence: confirmed
verified_count: 1
---"""

        oracle = poc.get('oracle', 'unknown') if isinstance(poc, dict) else 'unknown'
        body = f"""# {gen_claim[:80]}

## Technique
{gen_reason}

## Attack Pattern
- Vulnerability class: {vuln_class}
- Oracle used: {oracle}
"""
        if exploit_req:
            method = exploit_req.get('method', 'GET')
            body += f"- Method: {method}\n"

        body += f"""
## Detection Signals
- Look for similar patterns in endpoints with matching structure
- {gen_reason[:200] if gen_reason else 'See verification details'}

## Chain Hooks
- Can chain with: privilege escalation, data exfiltration
"""

        skill_dir.mkdir(parents=True, exist_ok=True)
        skill_path.write_text(frontmatter + "\n\n" + body, encoding="utf-8")
        log.info(f"[LEARNED] Wrote new skill: {skill_path}")
        return str(skill_path)

    except Exception as e:
        log.warning(f"[LEARNED] Failed to write skill: {e}")
        return None


def promote(slug: str, vuln_class: str) -> Optional[str]:
    """Move a skill from .pending/ to the promoted location. Returns new path or None."""
    pending = _LEARNED_ROOT / ".pending" / vuln_class / slug / "SKILL.md"
    if not pending.exists():
        return None
    dest_dir = _LEARNED_ROOT / vuln_class / slug
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "SKILL.md"
    shutil.move(str(pending), str(dest))
    log.info(f"[LEARNED] Promoted {slug} -> {dest}")
    return str(dest)


def list_pending() -> List[dict]:
    """Return all skills awaiting review in .pending/."""
    pending_root = _LEARNED_ROOT / ".pending"
    if not pending_root.exists():
        return []
    return [
        {"vuln_class": p.parent.parent.name, "slug": p.parent.name, "path": str(p)}
        for p in pending_root.rglob("SKILL.md")
    ]
