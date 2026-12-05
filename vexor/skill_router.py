"""SkillRouter — surface → ranked executable skills.

Gate 1 of the skill-driven coverage plan (docs/NORTH_STAR.md). Thin matcher:
given the active surface (vuln class, endpoint, tech, signals, CWE), return the
top-k *offensive* (WSTG/MITRE) skills whose methodology the model should follow.
Reuses the existing SkillLoader indices + lead_signals.SIGNAL_TO_SKILLS; the
harness does surface→skill, the model does skill→exploit. No per-class code.
"""
from collections import defaultdict
from typing import List, Optional

try:
    from .lead_signals import SIGNAL_TO_SKILLS
except ImportError:
    from lead_signals import SIGNAL_TO_SKILLS

# Normalize a candidate's vuln_class to a lead-signal key (where one exists).
_CLASS_TO_SIGNAL = {
    "sqli": "sqli", "injection": "sqli", "blind_sqli": "sqli", "nosqli": "sqli",
    "lfi": "lfi", "path_traversal": "path", "path": "path",
    "ssti": "ssti", "rce": "rce", "cmdi": "rce", "command_injection": "rce",
    "xss": "xss",
    "idor": "idor", "bola": "idor", "authz": "idor", "broken_access_control": "idor",
    "information_disclosure": "stack", "info_disclosure": "stack",
    "default_credentials": "creds", "creds": "creds",
}


class SkillRouter:
    """Rank corpus skills for an observed surface. Harness-side, deterministic
    (semantic search is opt-in to keep the hot path fast)."""

    def __init__(self, loader):
        self.loader = loader

    @staticmethod
    def _offensive(skill) -> bool:
        """Keep WSTG/MITRE (executable offensive methodology); drop CIS/NIST
        (defensive controls)."""
        try:
            if skill.is_cis or skill.is_nist:
                return False
            return bool(skill.is_wstg or skill.is_mitre
                        or getattr(skill, 'skill_type', '') == 'learned')
        except Exception:
            return True  # unknown type → don't over-filter

    def match(self, *, vuln_class: str = "", endpoint: str = "",
              tech: Optional[List[str]] = None, signals: Optional[List[str]] = None,
              cwe: str = "", k: int = 3, use_semantic: bool = False) -> List:
        """Return up to k ranked Skill objects, most relevant first."""
        if not self.loader:
            return []
        self.loader.build_index()

        scores: dict = defaultdict(float)
        objs: dict = {}

        def add(skill, w):
            if skill is None or not self._offensive(skill):
                return
            scores[skill.name] += w
            objs[skill.name] = skill

        # 1) Curated signal→skill map (highest weight; tier-1 beats tier-2).
        sigs = set(signals or [])
        mapped = _CLASS_TO_SIGNAL.get((vuln_class or "").lower())
        if mapped:
            sigs.add(mapped)
        for s in sigs:
            for tier_i, tier in enumerate(SIGNAL_TO_SKILLS.get(s, [])):
                for nm in tier:
                    add(self.loader.get_skill(nm), 3.0 - 0.5 * tier_i)

        # 2) CWE index (precise).
        if cwe:
            for sk in self.loader.search_by_cwe(cwe):
                add(sk, 2.5)

        # 3) Category + keyword on the class.
        if vuln_class:
            for sk in self.loader.search_by_category(vuln_class):
                add(sk, 1.5)
            for sk in self.loader.search(vuln_class, limit=5):
                add(sk, 1.0)

        # 4) Tech fingerprints.
        for t in (tech or []):
            for sk in self.loader.search_by_tech(t):
                add(sk, 1.0)

        # 5) Semantic (opt-in; model-load cost on first call).
        if use_semantic:
            q = f"{vuln_class} {endpoint}".strip()
            if q:
                try:
                    for sk in self.loader.semantic_search(q, limit=5):
                        add(sk, 1.0)
                except Exception:
                    pass

        ranked = sorted(objs.values(), key=lambda s: -scores[s.name])
        return ranked[:k]

    def match_names(self, **kw) -> List[str]:
        return [s.name for s in self.match(**kw)]
