"""Stage 4 operator UX — permission-gate logic.

The gate must (1) auto-approve when headless so the benchmark never hangs,
(2) gate bash + mutating/outbound HTTP in default mode, (3) honour auto/plan/
bypass modes and the always-allow set, and (4) route y/n/a from the single REPL
input channel to the waiting tool. Pure: no prompt, no network, no LLM.

The async helpers build the Lock/futures *inside* the running loop — on
Python 3.9 those bind to the loop at creation, so they must share one loop.
"""
import asyncio

from vexor.app_async import AsyncVexor


def _bare_app(interactive=True, mode="default"):
    """Only the state the gate touches — skips ChromaDB/LLM init. Loop-bound
    objects (lock/queue) are left None for callers that run inside a loop."""
    app = AsyncVexor.__new__(AsyncVexor)
    app._interactive = interactive
    app._perm_mode = mode
    app._always_allow = set()
    app._pending_approval = None
    app._approval_lock = None
    app._agent_running = True
    app._steering_queue = None
    return app


def _check(interactive, mode, tool, inp, always=None):
    async def go():
        app = _bare_app(interactive, mode)
        app._approval_lock = asyncio.Lock()
        if always:
            app._always_allow.update(always)
        return await app._check_permission(tool, inp)
    return asyncio.run(go())


def test_is_gated():
    app = _bare_app()
    assert app._is_gated("bash", {"command": "ls"})
    assert app._is_gated("http_request", {"method": "POST", "url": "x"})
    assert app._is_gated("http_request", {"method": "GET", "url": "x", "body": "p"})
    # recon GETs and read-only tools are NOT gated
    assert not app._is_gated("http_request", {"method": "GET", "url": "x"})
    assert not app._is_gated("note_finding", {"suspected_class": "sqli"})
    assert not app._is_gated("think", {"observation": "hmm"})


def test_headless_auto_approves():
    """The benchmark leaves _interactive False → everything runs, no hang."""
    assert _check(False, "default", "bash", {"command": "rm -rf /"})


def test_mode_auto_and_bypass_allow():
    for mode in ("auto", "bypass"):
        assert _check(True, mode, "bash", {"command": "ls"})


def test_plan_mode_blocks_mutations_allows_reads():
    assert not _check(True, "plan", "bash", {"command": "ls"})
    assert _check(True, "plan", "note_finding", {"suspected_class": "x"})


def test_always_allow_skips_prompt():
    assert _check(True, "default", "bash", {"command": "ls"}, always={"bash"})


def _answer_with(answer):
    """Drive the default-mode gate concurrently and feed the operator's reply."""
    async def go():
        app = _bare_app()
        app._approval_lock = asyncio.Lock()
        task = asyncio.create_task(app._check_permission("bash", {"command": "ls"}))
        for _ in range(200):               # wait for the prompt future to appear
            await asyncio.sleep(0.005)
            if app._pending_approval is not None:
                break
        await app.handle_input(answer)
        return await task, app
    return asyncio.run(go())


def test_default_mode_yes_no_always_round_trip():
    assert _answer_with("y")[0] is True
    assert _answer_with("")[0] is True        # bare Enter = yes
    assert _answer_with("n")[0] is False

    res, app = _answer_with("a")              # "a" allows now AND remembers
    assert res is True
    assert "bash" in app._always_allow


def test_cycle_mode():
    app = _bare_app(mode="default")
    for expected in ("auto", "plan", "bypass", "default"):
        app._cycle_mode()
        assert app._perm_mode == expected
