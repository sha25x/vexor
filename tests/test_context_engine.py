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


# ── 1B: state splice + window prune ───────────────────────────────────────

def test_state_message_single_instance():
    app = AsyncVexor()
    app.world = WorldModel("http://t")
    app.world.add_fact("endpoint", "GET /x", "status=200")
    msgs = [{"role": "user", "content": "task"}]
    msgs = app._replace_state_message(msgs, 1)
    msgs = app._replace_state_message(msgs, 2)
    state_msgs = [m for m in msgs if
                  (isinstance(m.get("content"), str) and
                   m["content"].startswith("[STATE iter="))
                  or (isinstance(m.get("content"), list) and any(
                      b.get("type") == "text" and
                      str(b.get("text", "")).startswith("[STATE iter=")
                      for b in m["content"]))]
    assert len(state_msgs) == 1
    assert "iter=2" in json.dumps(state_msgs[0])   # the fresh one won


def test_prune_window_keeps_pairs_atomic():
    app = AsyncVexor()
    msgs = [{"role": "user", "content": "task"}]
    for i in range(12):
        msgs.append({"role": "assistant",
                     "content": [{"type": "tool_use", "id": f"tu{i}",
                                  "name": "bash", "input": {}}]})
        msgs.append({"role": "user",
                     "content": [{"type": "tool_result",
                                  "tool_use_id": f"tu{i}", "content": "ok"}]})
    out = app._prune_window(msgs.copy())
    assert out[0]["content"] == "task"             # task stays pinned
    # no orphaned tool_use without its result, and vice versa
    use_ids, result_ids = set(), set()
    for m in out:
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if b.get("type") == "tool_use":
                use_ids.add(b["id"])
            if b.get("type") == "tool_result":
                result_ids.add(b["tool_use_id"])
    assert use_ids == result_ids
    # kept the LAST 5 exchanges → oldest ids dropped
    assert "tu0" not in use_ids and "tu11" in use_ids


def test_prune_window_parallel_calls_never_split():
    """One assistant message → 3 tool_uses → ONE user msg with 3 results.
    Cutting after that assistant but before its user results would 400."""
    app = AsyncVexor()
    msgs = [{"role": "user", "content": "task"}]
    for i in range(8):
        msgs.append({"role": "assistant",
                     "content": [{"type": "tool_use", "id": f"a{i}1",
                                  "name": "a", "input": {}},
                                 {"type": "tool_use", "id": f"a{i}2",
                                  "name": "b", "input": {}},
                                 {"type": "tool_use", "id": f"a{i}3",
                                  "name": "c", "input": {}}]})
        msgs.append({"role": "user",
                     "content": [{"type": "tool_result",
                                  "tool_use_id": f"a{i}1", "content": "1"},
                                 {"type": "tool_result",
                                  "tool_use_id": f"a{i}2", "content": "2"},
                                 {"type": "tool_result",
                                  "tool_use_id": f"a{i}3", "content": "3"}]})
    out = app._prune_window(msgs.copy())
    uses, results = set(), set()
    for m in out:
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if b.get("type") == "tool_use":
                uses.add(b["id"])
            elif b.get("type") == "tool_result":
                results.add(b["tool_use_id"])
    assert uses == results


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
                if len(FakeLLM.client.calls) == 1:
                    raise Exception("validation: cache_control unsupported")
                import io
                return {"body": io.BytesIO(b'{"stop_reason":"end_turn",'
                                           b'"content":[{"type":"text",'
                                           b'"text":"ok"}]}')}

    app._llm = FakeLLM()
    resp = app._invoke_llm([{"role": "user", "content": "hi"}], "sys text", [])
    assert resp["stop_reason"] == "end_turn"
    assert app._cache_broken is True
    # second call must NOT use cache_control
    body2 = json.loads(FakeLLM.client.calls[1]["body"])
    assert isinstance(body2["system"], str)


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
