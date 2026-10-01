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
        # baseline (own record, id=1) vs exploit (another user, id=2): a real
        # IDOR exposes a different user's PII — substantially different bodies.
        if "2" in url:
            return {"status": 200, "body": '{"id":2,"name":"Bob Smith","email":"bob@corp.com","ssn":"999-88-7777"}'}
        return {"status": 200, "body": '{"id":1,"name":"Alice Jones","email":"alice@home.net","ssn":"111-22-3333"}'}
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


def test_diff_oracle_confirms_despite_per_request_nonce():
    """The capture-gap bug: an auth bypass returns a DIFFERENT JWT each call.
    Byte-identity refuted it; nonce-tolerant reproduction must CONFIRM it."""
    reg, cid = _reg_with_note("sqli")
    import itertools
    counter = itertools.count()
    def fake(method="GET", url="", headers=None, body=None, **k):
        if body and "OR 1=1" in str(body):           # exploit → admin JWT (varies)
            return {"status": 200, "body": '{"authentication":{"token":"JWT_%d"}}' % next(counter)}
        return {"status": 401, "body": '{"error":"Invalid email or password"}'}  # baseline
    reg._send_request = fake
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "diff",
        "baseline": {"method": "POST", "url": "http://t/rest/user/login",
                     "body": '{"email":"a@b.c","password":"x"}'},
        "exploit": {"method": "POST", "url": "http://t/rest/user/login",
                    "body": '{"email":"\' OR 1=1--","password":"x"}'}})
    assert out["verdict"] == "confirmed", out
    assert reg.world.candidates[cid].state == "confirmed"


def test_diff_oracle_refutes_flaky_status():
    """Unstable exploit status (200 then 500) must NOT confirm."""
    reg, cid = _reg_with_note("sqli")
    import itertools
    c = itertools.count()
    def fake(method="GET", url="", headers=None, body=None, **k):
        if body and "OR 1=1" in str(body):
            return {"status": 200 if next(c) % 2 == 0 else 500, "body": "x"}
        return {"status": 401, "body": "no"}
    reg._send_request = fake
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "diff",
        "baseline": {"url": "http://t/l", "body": "{}"},
        "exploit": {"url": "http://t/l", "body": "' OR 1=1--"}})
    assert out["verdict"] == "refuted"


def test_time_oracle_refutes_no_delay():
    reg, cid = _reg_with_note("sqli")
    reg._send_request = lambda *a, **k: {"status": 200, "body": "ok"}
    out = reg.get_tool("verify_finding").handler({
        "candidate_id": cid, "oracle": "time", "expected_delay_s": 1.0,
        "baseline": {"url": "http://t/x"}, "exploit": {"url": "http://t/x"}})
    assert out["verdict"] == "refuted"
