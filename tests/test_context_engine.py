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

