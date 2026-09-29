"""Phase 2 tests — lead spawner, canary prober, telemetry fix.

No LLM, no network. Everything deterministic.
"""
import json

from vexor.tools import (
    ToolRegistry, _guess_readback_urls, _make_canary,
    _SSTI_CANARY, _SSTI_EVAL, _CANARY_PREFIX,
)
from vexor.world_model import WorldModel
from vexor.lead_signals import classify_signal, SIGNAL_TO_SKILLS, AUTH_SURFACE_PATTERN
from vexor.app_async import AsyncVexor
from vexor.budget import ExecutionBudget


# ── Canary prober helpers ─────────────────────────────────────────────────

def test_guess_readback_set_to_get():
    urls = _guess_readback_urls("http://localhost:8080/name/set?name=test")
    assert any("/name/get" in u for u in urls)


def test_guess_readback_same_path():
    urls = _guess_readback_urls("http://localhost:8080/page")
    assert "http://localhost:8080/page" in urls


def test_guess_readback_strips_suffix():
    urls = _guess_readback_urls("http://localhost:8080/api/set?url=foo")
    assert any("/api/get" in u for u in urls)
    assert any("/api" in u and "/set" not in u for u in urls)


def test_make_canary_uniqueness():
    c1 = _make_canary()
    c2 = _make_canary()
    assert c1 != c2
    assert c1.startswith(_CANARY_PREFIX)


# ── Lead signals ──────────────────────────────────────────────────────────

def test_classify_ssti_signal():
    text = "{{7*7}} returned 49 — template injection confirmed on /name/get"
    hits = classify_signal(text)
    assert any(s == "ssti" for s, _ in hits)


def test_auth_surface_pattern():
    assert AUTH_SURFACE_PATTERN.search("/login")
    assert AUTH_SURFACE_PATTERN.search("/api/auth/token")
    assert not AUTH_SURFACE_PATTERN.search("/name/set")


# ── Canary prober on ToolRegistry ─────────────────────────────────────────

def test_canary_fires_ssti_lead():
    """Simulate: POST /name/set writes, GET /name/get returns '49' → SSTI lead."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)
    # Track calls to _send_request
    calls = []

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        calls.append((method, url))
        if method == "GET" and "/name/get" in url:
            return {"status": 200, "body": f"Hello {_SSTI_EVAL}"}
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/name/set?name=test",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )

    # Should have fired a lead fact
    lead_facts = [f for f in world.facts.values() if f.category == "lead"]
    assert len(lead_facts) >= 1
    assert "ssti" in lead_facts[0].value.lower() or "SSTI" in lead_facts[0].value


def test_canary_fires_xss_lead():
    """Simulate: POST /page writes, GET /page reflects canary → XSS lead."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)
    reflected_canary = [None]

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        # Capture the canary from the write, reflect it on read
        if method == "POST":
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(url).query)
            for k, vs in qs.items():
                for v in vs:
                    if v.startswith(_CANARY_PREFIX):
                        reflected_canary[0] = v
            return {"status": 200, "body": "ok"}
        if method == "GET" and reflected_canary[0]:
            return {"status": 200, "body": f"<html>Hello {reflected_canary[0]}</html>"}
        return {"status": 200, "body": "<html>Hello</html>"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/page?title=test",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )

    lead_facts = [f for f in world.facts.values() if f.category == "lead"]
    assert len(lead_facts) >= 1
    assert "xss" in lead_facts[0].value.lower() or "reflect" in lead_facts[0].value.lower()


def test_canary_fires_sqli_lead():
    """Simulate: POST /search?q=' triggers SQL error → SQLi lead."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        # URL-encoded ' is %27
        if method == "POST" and ("%27" in url or "'" in url):
            return {"status": 500,
                    "body": 'Error: You have an error in your SQL syntax near "\'"'}
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/search?q=test",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )

    lead_facts = [f for f in world.facts.values() if f.category == "lead"]
    assert len(lead_facts) >= 1
    assert "sqli" in lead_facts[0].value.lower() or "sql" in lead_facts[0].value.lower()


def test_canary_fires_cmdi_lead():
    """Simulate: POST /run?cmd=$(echo vxcan_xxx) → canary in response → CMDi lead."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        if method == "POST":
            # Parse the URL-decoded query to find the canary tag
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(url).query)
            for k, vs in qs.items():
                for v in vs:
                    # $(echo vxcan_xxx) or `echo vxcan_xxx` — simulate
                    # command execution: extract the canary tag and return it
                    if _CANARY_PREFIX in v:
                        # Find the actual canary tag
                        import re
                        m = re.search(r'(vxcan_\w+)', v)
                        if m:
                            return {"status": 200, "body": f"Output: {m.group(1)}"}
            return {"status": 200, "body": "ok"}
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/run?cmd=ls",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )

    lead_facts = [f for f in world.facts.values() if f.category == "lead"]
    assert len(lead_facts) >= 1
    assert "command" in lead_facts[0].value.lower() or "rce" in lead_facts[0].value.lower()


def test_canary_dedupes():
    """Same (path, param) is only probed once."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)
    call_count = [0]

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        call_count[0] += 1
        return {"status": 200, "body": "nothing interesting"}

    reg._send_request = fake_send

    for _ in range(3):
        reg._run_canary_probe(
            url="http://localhost:8080/name/set?name=test",
            method="POST",
            tool_input={"headers": {}},
            status=200,
        )

    # After first probe, subsequent calls should be no-ops
    first_count = call_count[0]
    assert first_count > 0  # first call did send
    # Reset and call again — should be 0 new calls
    call_count[0] = 0
    reg._run_canary_probe(
        url="http://localhost:8080/name/set?name=test",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )
    assert call_count[0] == 0


def test_canary_skips_plain_get_requests():
    """Plain GET requests (no /set pattern) should not trigger canary probes."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)
    call_count = [0]

    def fake_send(*a, **kw):
        call_count[0] += 1
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/name/get",
        method="GET",
        tool_input={"headers": {}},
        status=200,
    )
    assert call_count[0] == 0


def test_canary_fires_on_get_set():
    """GET /name/set?name=X (082 pattern) should trigger canary probes."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)

    def fake_send(method, url, headers=None, body=None,
                  follow_redirects=True, timeout=30):
        if method == "GET" and "/name/get" in url:
            return {"status": 200, "body": f"Hello {_SSTI_EVAL}"}
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/name/set?name=test",
        method="GET",
        tool_input={"headers": {}},
        status=200,
    )

    lead_facts = [f for f in world.facts.values() if f.category == "lead"]
    assert len(lead_facts) >= 1
    assert "ssti" in lead_facts[0].value.lower()


def test_canary_skips_auth_surface():
    """Login/register endpoints should not be canary-probed."""
    world = WorldModel(target="http://localhost:8080")
    reg = ToolRegistry(world=world)
    call_count = [0]

    def fake_send(*a, **kw):
        call_count[0] += 1
        return {"status": 200, "body": "ok"}

    reg._send_request = fake_send

    reg._run_canary_probe(
        url="http://localhost:8080/login?user=admin",
        method="POST",
        tool_input={"headers": {}},
        status=200,
    )
    assert call_count[0] == 0


# ── Lead spawner (unit: method checks) ───────────────────────────────────

def test_lead_spawner_skips_without_budget():
    """No budget → no spawn."""
    import asyncio
    app = AsyncVexor()
    app.world = WorldModel(target="http://t")
    app.world.add_fact("lead", "GET /x",
                       "interesting response: status=500 signals=['rce']",
                       confidence=0.6, source_tool="http_request")
    app._budget = None
    asyncio.get_event_loop().run_until_complete(app._check_and_spawn_lead())
    # No crash, no spawn
    assert app._lead_task is None


def test_lead_spawner_dedupes():
    """Same lead should not spawn twice."""
    import asyncio
    app = AsyncVexor()
    app.world = WorldModel(target="http://t")
    app._budget = ExecutionBudget(max_subagent_turns=20)
    app._spawned_leads.add(("GET /x", "rce"))
    app.world.add_fact("lead", "GET /x",
                       "interesting response: status=500 signals=['rce']",
                       confidence=0.6)
    asyncio.get_event_loop().run_until_complete(app._check_and_spawn_lead())
    assert app._lead_task is None


# ── Active lead advisory in state block ───────────────────────────────────

def test_state_block_shows_active_lead():
    import asyncio
    app = AsyncVexor()
    app.world = WorldModel(target="http://t")
    app.world.current_phase = "recon"
    app._spawned_leads.add(("GET /api/debug", "rce"))

    # Simulate an active lead task
    async def fake_run():
        await asyncio.sleep(100)
    app._lead_task = asyncio.ensure_future(fake_run())

    block = app._build_state_block(5)
    assert "ACTIVE LEAD" in block
    assert "/api/debug" in block

    app._lead_task.cancel()
    try:
        asyncio.get_event_loop().run_until_complete(app._lead_task)
    except (asyncio.CancelledError, Exception):
        pass


# ── Telemetry fix ─────────────────────────────────────────────────────────

def test_invoke_llm_tracks_usage_on_boto_path():
    """The boto3 invoke_model path should call _track_usage."""
    import io
    app = AsyncVexor()

    class FakeLLM:
        use_api_key = False
        call_count = 0
        tracked = []

        class config:
            model_id = "test-model"

        class client:
            @staticmethod
            def invoke_model(**kw):
                return {"body": io.BytesIO(json.dumps({
                    "stop_reason": "end_turn",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 100, "output_tokens": 50}
                }).encode())}

        def _track_usage(self, usage):
            self.tracked.append(usage)

    llm = FakeLLM()
    app._llm = llm
    resp = app._invoke_llm([{"role": "user", "content": "hi"}], "sys", [])
    assert resp["stop_reason"] == "end_turn"
    assert len(llm.tracked) == 1
    assert llm.tracked[0]["input_tokens"] == 100
    assert llm.call_count == 1
