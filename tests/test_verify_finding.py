"""Stage 2 (PROVE): verify_finding produces a measured, class-appropriate PoC
and only confirms on a real, reproducible signal."""
import time
from vexor.tools import ToolRegistry
from vexor.world_model import WorldModel


def _reg_with_note(vclass="idor"):
    w = WorldModel("http://t")
    node = w._add_node("endpoint", "GET /api/Users/1")
    cid = w.add_candidate(vclass, node, claim="x")
    reg = ToolRegistry(world=w)
    reg._burp_available = False
    return reg, cid


def test_diff_oracle_confirms_stable_differential():
    reg, cid = _reg_with_note("idor")
    def fake(method, url, headers=None, body=None, **k):
        # baseline (id=1) vs exploit (id=2) return different, stable bodies
        return {"status": 200, "body": "USER_B_DATA" if "2" in url else "USER_A_DATA"}
    reg._send_request = fake
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "diff",
        "baseline": {"method": "GET", "url": "http://t/api/Users/1"},
        "exploit": {"method": "GET", "url": "http://t/api/Users/2"}})
    assert out["verdict"] == "confirmed"
    assert out["poc"]["reproduced"] is True
    assert reg.world.candidates[cid].state == "confirmed"


def test_diff_oracle_refutes_identical_response():
    reg, cid = _reg_with_note("idor")
    reg._send_request = lambda *a, **k: {"status": 200, "body": "SAME"}
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "diff",
        "baseline": {"url": "http://t/a"}, "exploit": {"url": "http://t/a"}})
    assert out["verdict"] == "refuted"
    assert reg.world.candidates[cid].state == "refuted"


def test_time_oracle_confirms_delay():
    reg, cid = _reg_with_note("sqli")
    def fake(method="GET", url="", headers=None, body=None, **k):
        if body and "SLEEP" in str(body):
            time.sleep(0.3)                      # scaled-down injected delay
        return {"status": 200, "body": "ok"}
    reg._send_request = fake
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "time", "expected_delay_s": 0.3,
        "baseline": {"method": "POST", "url": "http://t/login", "body": "{}"},
        "exploit": {"method": "POST", "url": "http://t/login",
                    "body": "{\"email\":\"' OR SLEEP(1)--\"}"}})
    assert out["verdict"] == "confirmed"
    assert out["poc"]["exploit_mean_s"] > out["poc"]["baseline_mean_s"]


def test_time_oracle_refutes_no_delay():
    reg, cid = _reg_with_note("sqli")
    reg._send_request = lambda *a, **k: {"status": 200, "body": "ok"}
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "time", "expected_delay_s": 1.0,
        "baseline": {"url": "http://t/x"}, "exploit": {"url": "http://t/x"}})
    assert out["verdict"] == "refuted"
