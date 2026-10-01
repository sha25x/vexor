"""Gate 2 — injection: the routed skill methodology for the top pending
candidate appears in the per-turn state block, and is cached per candidate."""
from pathlib import Path

from vexor.app_async import AsyncVexor
from vexor.world_model import WorldModel
from vexor.skill_loader import SkillLoader
from vexor.skill_router import SkillRouter

SKILL_DIR = Path(__file__).parent.parent / ".vexor-skills" / "skill"


def _app_with_candidate(vuln_class="sqli"):
    app = AsyncVexor()
    app.world = WorldModel("http://t")
    app.world.current_phase = "exploit"
    node = app.world._add_node("endpoint", "POST /rest/user/login")
    app.world.add_candidate(vuln_class, node, claim="login injection")
    loader = SkillLoader(SKILL_DIR); loader.build_index()
    app._skill_router = SkillRouter(loader)
    return app


def test_skill_injected_for_pending_candidate():
    app = _app_with_candidate("sqli")
    md = app._inject_skill_for_active_candidate()
    assert "Methodology —" in md and "wstg-inpv-05" in md
    assert "note_finding" in md and "verify_finding" in md


def test_injection_cached_per_candidate():
    app = _app_with_candidate("idor")
    a = app._inject_skill_for_active_candidate()
    b = app._inject_skill_for_active_candidate()
    assert a == b and len(app._skill_inject_cache) == 1


def test_no_injection_without_pending():
    app = AsyncVexor()
    app.world = WorldModel("http://t")
    loader = SkillLoader(SKILL_DIR); loader.build_index()
    app._skill_router = SkillRouter(loader)
    assert app._inject_skill_for_active_candidate() == ""


def test_injection_rides_state_block():
    app = _app_with_candidate("ssti")
    block = app._build_state_block(1)
    assert "wstg-inpv-18" in block or "Methodology —" in block
