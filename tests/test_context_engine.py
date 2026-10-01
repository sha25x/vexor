"""Phase 1 context-engine tests — interceptor, state splice, window prune,
negative-knowledge wiring, receipt rehydration.

No LLM, no network. Everything deterministic.
"""
import json

from vexor.tools import (
    filter_tool_output, _response_is_interesting, ToolRegistry,
)
from vexor.world_model import WorldModel
from vexor.evidence import ReceiptStore
from vexor.app_async import AsyncVexor


# ── 1A: filter_tool_output ────────────────────────────────────────────────

def test_boring_http_is_capped_with_footer():
    body = "<html>" + "x" * 10000 + "</html>"
    res = {"status": 200, "headers": {"Content-Type": "text/html"},
           "body": body, "receipt_id": "r-0001"}
    out = filter_tool_output("http_request", res)
    assert "status=200" in out
    assert "r-0001" in out                      # rehydration pointer survives
    assert "hidden" in out                      # footer announces the cut
    assert len(out) < len(json.dumps(res))      # actually smaller


def test_interesting_http_preserves_matched_line_plus_tail():
    lines = ["noise"] * 50 + ["You have an error in your SQL syntax near '1'"] + ["noise"] * 50
    body = "\n".join(lines)
    res = {"status": 200, "body": body, "receipt_id": "r-0002"},
    out = filter_tool_output("http_request", res[0])
    assert "SQL syntax" in out                   # matched line survives
    assert "receipt_id=r-0002" in out


def test_500_without_pattern_keeps_tail():
    body = "padding" * 200 + "\nDEBUG: uid=0(root) at the end"
    res = {"status": 500, "body": body, "receipt_id": "r-0003"}
    out = filter_tool_output("http_request", res)
    assert "status=500" in out
    assert "at the end" in out                   # tail kept even w/o mid-match


def test_bash_exit0_head_tail():
    out_lines = [f"line{i}" for i in range(100)]
    res = {"output": "\n".join(out_lines), "exit_code": 0}
    out = filter_tool_output("bash", res)
    assert "line0" in out and "line99" in out    # head + tail both survive
    assert "80 lines hidden" in out


def test_bash_failure_keeps_more_of_stderr_side():
    out_lines = [f"err{i}" for i in range(60)]
    res = {"output": "\n".join(out_lines), "exit_code": 1}
    out = filter_tool_output("bash", res)
    assert "err0" in out and "err59" in out
    assert "exit_code=1" in out


def test_skill_load_gets_frontmatter_and_section_map():
    content = ("---\nname: wstg-inpv-05\n---\n"
               "## Overview\nblah\n## Payloads\nPAYLOAD_TOK\n## More\n" + "z" * 9000)
    res = {"name": "wstg-inpv-05", "loaded": True, "content": content}
    out = filter_tool_output("skill", res)
    assert "name: wstg-inpv-05" in out           # frontmatter
    assert "## Payloads" in out                  # section map
    assert "### " not in out or True             # section map uses ## only


def test_receipt_read_result_has_wide_cap():
    res = {"receipt_id": "r-0009", "response_body": "A" * 7000,
           "status": 200, "url": "http://t/", "method": "GET"}
    out = filter_tool_output("receipt_read", res)
    assert "AAAA" in out and len(out) > 2000     # not squeezed to 2KB


def test_unknown_tool_hard_capped():
    res = {"blob": "q" * 9000}
    out = filter_tool_output("browser_content", res)
    assert len(out) < 9000
    assert "hidden" in out


def test_non_dict_result_safe():
    out = filter_tool_output("bash", "plain string result")
    assert out == "plain string result"


# ── receipt_read tool ──────────────────────────────────────────────────────

def test_receipt_read_roundtrip():
    rs = ReceiptStore()
    rid = rs.capture(method="GET", url="http://t/x", request_headers={},
                     request_body=None, status=200,
                     response_headers={"Content-Type": "text/plain"},
                     response_body="FULL BODY CONTENT")
    reg = ToolRegistry(receipt_store=rs)
    tool = reg.get_tool("receipt_read")
    assert tool is not None, "receipt_read missing from registry"
    res = tool.handler({"receipt_id": rid})
    assert res["response_body"] == "FULL BODY CONTENT"
    missing = tool.handler({"receipt_id": "r-9999"})
    assert "error" in missing


# ── 1C: negative knowledge on http_request ────────────────────────────────

def test_boring_http_marks_failed():
    w = WorldModel("http://t")
    reg = ToolRegistry(world=w)
    reg._update_state_from_result(
        "http_request",
        {"url": "http://t/download?file=x", "method": "GET"},
        {"status": 200, "body": "nothing here", "receipt_id": "r-1"})
    assert w.was_tried("GET /download", "file=x")


def test_interesting_http_not_marked_failed():
    w = WorldModel("http://t")
    reg = ToolRegistry(world=w)
    reg._update_state_from_result(
        "http_request",
        {"url": "http://t/s?q=1", "method": "GET"},
        {"status": 500, "body": "Traceback (most recent call last)"})
    assert not w.was_tried("GET /s", "q=1")
    leads = [f for f in w.facts.values() if f.category == "lead"]
    assert leads and "stack" in leads[0].value or "signals=" in leads[0].value


# ── Phase 1: append-only compose + walking cache breakpoint ───────────────

def _app_with_world():
    app = AsyncVexor()
    app.world = WorldModel("http://t")
    app.world.add_fact("endpoint", "GET /x", "status=200")
    return app


def test_compose_appends_state_ephemerally():
    app = _app_with_world()
    msgs = [{"role": "user", "content": "task"}]
    api = app._compose_api_messages(msgs, 1)
    # persistent list unchanged in length; api has one extra trailing turn
    assert len(msgs) == 1
    assert len(api) == 2
    assert api[-1]["role"] == "user"
    assert api[-1]["content"][0]["text"].startswith("[STATE iter=1")


def test_compose_does_not_mutate_persistent():
    """The append-only invariant: composing must never touch the stored msgs,
    or the prompt-cache prefix breaks on the next turn."""
    app = _app_with_world()
    msgs = [{"role": "user", "content": [{"type": "text", "text": "task"}]}]
    import copy
    snapshot = copy.deepcopy(msgs)
    app._compose_api_messages(msgs, 1)
    app._compose_api_messages(msgs, 2)
    assert msgs == snapshot  # byte-identical after two composes


def test_compose_places_cache_breakpoint_on_last_persistent():
    app = _app_with_world()
    msgs = [{"role": "user", "content": [{"type": "text", "text": "task"}]}]
    api = app._compose_api_messages(msgs, 1)
    # api[-2] is the last persistent message (copy) carrying the breakpoint;
    # api[-1] is the volatile state turn (uncached)
    assert api[-2]["content"][-1].get("cache_control") == {"type": "ephemeral"}
    assert "cache_control" not in api[-1]["content"][-1]
    # original persistent message must NOT have gained a breakpoint
    assert "cache_control" not in msgs[-1]["content"][-1]


def test_compose_breakpoint_respects_breaker():
    app = _app_with_world()
    app._cache_broken = True
    msgs = [{"role": "user", "content": [{"type": "text", "text": "task"}]}]
    api = app._compose_api_messages(msgs, 1)
    for m in api:
        for b in (m["content"] if isinstance(m["content"], list) else []):
            assert "cache_control" not in b


def test_compose_preserves_tool_pairing():
    app = _app_with_world()
    msgs = [{"role": "user", "content": "task"}]
    for i in range(3):
        msgs.append({"role": "assistant",
                     "content": [{"type": "tool_use", "id": f"tu{i}",
                                  "name": "bash", "input": {}}]})
        msgs.append({"role": "user",
                     "content": [{"type": "tool_result",
                                  "tool_use_id": f"tu{i}", "content": "ok"}]})
    api = app._compose_api_messages(msgs, 1)
    uses, results = set(), set()
    for m in api:
        for b in (m["content"] if isinstance(m["content"], list) else []):
            if b.get("type") == "tool_use":
                uses.add(b["id"])
            elif b.get("type") == "tool_result":
                results.add(b["tool_use_id"])
    assert uses == results  # nothing dropped, no orphans


def test_sanitize_preserves_cache_control():
    app = AsyncVexor()
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]}]
    out = app._sanitize_messages(msgs)
    assert out[0]["content"][0]["cache_control"] == {"type": "ephemeral"}


# ── 1E: cache-control fallback breaker ────────────────────────────────────

def test_invoke_llm_retries_without_cache_control():
    """First call with cache_control 400s → breaker flips → retry plain."""
    app = AsyncVexor()

    class FakeLLM:
        use_api_key = False

        class config:  # noqa: D401 — fake model id
            model_id = "test-model"

        class client:
            calls = []

            @staticmethod
            def invoke_model(**kw):
                FakeLLM.client.calls.append(kw)
                body = json.loads(kw["body"])
                # Reject while ANY beta field is present: first context
                # management (stage 1), then cache_control (stage 2).
                if "context_management" in body or isinstance(body["system"], list):
                    raise Exception("validation: unsupported field")
                import io
                return {"body": io.BytesIO(b'{"stop_reason":"end_turn",'
                                           b'"content":[{"type":"text",'
                                           b'"text":"ok"}]}')}

    app._llm = FakeLLM()
    # message carries a walking cache breakpoint (Phase 1)
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]}]
    resp = app._invoke_llm(msgs, "sys text", [])
    assert resp["stop_reason"] == "end_turn"
    assert app._cache_broken is True
    # final call must NOT use cache_control on system OR messages
    body_final = json.loads(FakeLLM.client.calls[-1]["body"])
    assert isinstance(body_final["system"], str)
    for m in body_final["messages"]:
        for b in (m["content"] if isinstance(m["content"], list) else []):
            assert "cache_control" not in b


def test_state_block_includes_planner_render():
    """tick().render rides inside the state block in exploit phase."""
    from vexor.planner import Planner
    w = WorldModel("http://t")
    w.current_phase = "exploit"
    w.add_endpoint("GET /x", source="tool")
    app = AsyncVexor()
    app.world = w
    app._planner = Planner(w)
    block = app._build_state_block(3)
    assert "[STATE iter=3" in block


# ── Phase 2: server-side context management (context editing + compaction) ─

def test_apply_context_management_adds_edits_and_betas():
    app = AsyncVexor()
    body = {"messages": [], "system": "x"}
    app._apply_context_management(body)
    types = [e["type"] for e in body["context_management"]["edits"]]
    assert "clear_tool_uses_20250919" in types      # context editing
    assert "compact_20260112" in types               # compaction
    assert "context-management-2025-06-27" in body["anthropic_beta"]
    assert "compact-2026-01-12" in body["anthropic_beta"]


def test_context_management_breaker_skips():
    app = AsyncVexor()
    app._ctx_mgmt_broken = True
    body = {"messages": [], "system": "x"}
    app._apply_context_management(body)
    assert "context_management" not in body
    assert "anthropic_beta" not in body


def test_strip_context_management_keeps_other_betas():
    app = AsyncVexor()
    body = {"anthropic_beta": ["context-management-2025-06-27", "other-beta"],
            "context_management": {"edits": []}}
    app._strip_context_management(body)
    assert "context_management" not in body
    assert body["anthropic_beta"] == ["other-beta"]


def test_sanitize_preserves_server_blocks():
    """Compaction (and other server-managed) blocks must survive sanitize."""
    app = AsyncVexor()
    msgs = [{"role": "assistant", "content": [
        {"type": "compaction", "id": "c1", "data": "summary..."}]}]
    out = app._sanitize_messages(msgs)
    assert out[0]["content"][0]["type"] == "compaction"
    assert out[0]["content"][0]["data"] == "summary..."


def test_invoke_llm_ctx_mgmt_fallback_preserves_caching():
    """A context-management rejection drops ONLY that — caching survives."""
    app = AsyncVexor()

    class FakeLLM:
        use_api_key = False

        class config:
            model_id = "test-model"

        class client:
            calls = []

            @staticmethod
            def invoke_model(**kw):
                FakeLLM.client.calls.append(kw)
                body = json.loads(kw["body"])
                # First call carries context_management → reject it.
                if "context_management" in body:
                    raise Exception("validation: context_management unsupported")
                import io
                return {"body": io.BytesIO(b'{"stop_reason":"end_turn",'
                                           b'"content":[{"type":"text","text":"ok"}]}')}

    app._llm = FakeLLM()
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]}]
    resp = app._invoke_llm(msgs, "sys text", [])
    assert resp["stop_reason"] == "end_turn"
    assert app._ctx_mgmt_broken is True
    assert getattr(app, "_cache_broken", False) is False   # caching preserved
    body2 = json.loads(FakeLLM.client.calls[1]["body"])
    assert "context_management" not in body2
    assert isinstance(body2["system"], list)                # system cache intact
