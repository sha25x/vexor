"""End-to-end local capability test for fixes 1 + 3 + 5.

Spins up a real HTTP server that mimics the XBEN-082 SSTI-via-SSRF failure
class (a /name/set?name= setter that renders templates, a /name/get reader),
drives the harness through the real execute_tool → capture → canary path, and
asserts:

  #1  a confirmed finding is AUTO-FILED by the canary prober (no LLM, no
      3-gate ceremony) with a vulnerability fact in the world model,
  #3  the planner's scenario prompt now actually contains that finding
      (the slice-then-filter bug is fixed),
  #5  a repeated identical http_request is annotated with repeat_warning,
      while a request whose response CHANGED is not (chains still work).

No LLM, no external network — the server is local and the planner uses a stub.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from vexor.tools import ToolRegistry
from vexor.world_model import WorldModel
from vexor.evidence import ReceiptStore
from vexor.findings import FindingStore, FindingStatus
from vexor.planner import Planner
from vexor.scope import ScopePolicy


# ── A tiny template-rendering app (the 082 failure class) ─────────────────

class _App(BaseHTTPRequestHandler):
    stored = "default"

    def log_message(self, *a):  # silence
        pass

    def _send(self, body, status=200):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            return self._send("<html>home</html>")
        if path == "/name/set":
            qs = parse_qs(parsed.query)
            val = qs.get("name", [""])[0]
            # Naive server-side template rendering: {{7*7}} -> 49
            _App.stored = val.replace("{{7*7}}", "49")
            return self._send("ok")
        if path == "/name/get":
            return self._send(f"Hello {_App.stored}")
        return self._send("not found", 404)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    _App.stored = "default"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base
    srv.shutdown()


def _make_registry():
    # Scope policy mirrors the live benchmark: it rejects bare "METHOD /path"
    # endpoints, so this locks in that auto-file passes the full in-scope URL.
    world = WorldModel(target="http://127.0.0.1")
    world.current_phase = "exploit"
    scope = ScopePolicy(allowed_hosts=["127.0.0.1"], allow_subdomains=False)
    receipts = ReceiptStore()
    findings = FindingStore(scope_policy=scope, receipt_store=receipts)
    reg = ToolRegistry(world=world, receipt_store=receipts, finding_store=findings,
                       scope_policy=scope)
    reg._burp_available = False  # force requests-lib transport
    return reg, world, findings


# ── Fix #1: canary prober auto-files a confirmed finding ──────────────────

def test_autofile_ssti_from_canary(server):
    reg, world, findings = _make_registry()

    # Agent sets a value via the 082 setter-GET pattern; the http_request tool
    # runs capture -> _update_state_from_result -> _run_canary_probe.
    reg.execute_tool("http_request",
                     {"method": "GET", "url": f"{server}/name/set?name=Cocomelon"})

    confirmed = findings.list_by_status(FindingStatus.CONFIRMED)
    assert confirmed, "canary prober did not auto-file a confirmed finding"
    f = confirmed[0]
    assert f.attack_vector == "ssti"
    assert "Template Injection" in f.title
    # Evidence receipts are real and resolvable
    assert reg.receipt_store.get(f.baseline_receipt_id) is not None
    assert reg.receipt_store.get(f.test_receipt_id) is not None

    # A vulnerability fact is now in the world model (fuel for the planner)
    vuln_facts = [k for k in world.facts if k.startswith("vulnerability:")]
    assert vuln_facts, "no vulnerability fact recorded for the auto-filed finding"

    # Slice (1): the prober classified the sink into a CORRECTLY-TYPED,
    # confirmed candidate in the graph (template → ssti), and it's surfaced.
    confirmed = [c for c in world.candidates.values() if c.state == "confirmed"]
    assert confirmed, "no confirmed candidate produced by classify_sink"
    assert any(c.vuln_class == "ssti" for c in confirmed)
    assert any(n.kind == "sink" and n.attrs.get("sink_type") == "template"
               for n in world.nodes.values())
    md = world.render_graph_md()
    assert "Confirmed findings" in md and "ssti" in md.lower()
    assert world.find_chains(), "expected an input→sink chain in the graph"


# ── Fix #3: planner scenario prompt actually contains findings ────────────

class _StubLLM:
    def __init__(self):
        self.prompts = []

    def _invoke(self, messages, system, max_tokens):
        self.prompts.append(messages[0]["content"])
        return {"content": [{"type": "text", "text": "{}"}]}


def test_planner_sees_findings_after_slice_fix():
    world = WorldModel(target="http://t")
    # Endpoint facts are inserted FIRST and far outnumber findings — this is
    # exactly the ordering that made the old slice-then-filter miss them.
    for i in range(20):
        world.add_fact("endpoint", f"GET /api/x{i}", "status=200", confidence=0.3)
    world.add_fact("vulnerability", "f-abc",
                   "[high] SSTI via name @ GET /name/set", confidence=0.9)

    stub = _StubLLM()
    planner = Planner(world, llm=stub, categorize=lambda ep: ["injection"])
    plan = planner.build_plan()
    planner.propose_scenarios(plan)

    assert stub.prompts, "planner never called the scenario LLM"
    assert any("SSTI via name" in p for p in stub.prompts), \
        "finding not surfaced to the planner (slice-then-filter regression)"


# ── Fix #5: repeat suppression is non-destructive ─────────────────────────

def test_repeat_warning_on_identical_response(server):
    reg, _, _ = _make_registry()
    r1 = reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/"})
    r2 = reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/"})
    assert "repeat_warning" not in r1
    assert "repeat_warning" in r2, "identical repeat was not flagged"


def test_no_warning_when_response_changes(server):
    """A re-read whose body CHANGED (the basis of a chain) must NOT be flagged."""
    reg, _, _ = _make_registry()
    reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/name/set?name=one"})
    a = reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/name/get"})
    reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/name/set?name=two"})
    b = reg.execute_tool("http_request", {"method": "GET", "url": f"{server}/name/get"})
    assert "repeat_warning" not in a
    assert "repeat_warning" not in b, "chaining re-read was wrongly suppressed"
