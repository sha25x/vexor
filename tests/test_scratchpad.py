"""Stage 1 (DOCUMENT): cheap note_finding tool + harness auto-note.
Documenting is zero-proof and never promotes past 'noticed' — proof is Stage 2."""
from vexor.tools import ToolRegistry
from vexor.world_model import WorldModel


def _reg():
    return ToolRegistry(world=WorldModel("http://t"))


def test_note_finding_creates_noticed_candidate():
    r = _reg()
    out = r.get_tool("note_finding").handler({
        "endpoint": "GET /api/Users", "suspected_class": "information_disclosure",
        "why": "returns all users with emails"})
    assert out["noted"] and out["state"] == "noticed"
    c = r.world.candidates[out["id"]]
    assert c.vuln_class == "information_disclosure" and c.state == "noticed"


def test_auto_note_information_disclosure():
    r = _reg()
    body = '{"data":[{"email":"a@x.com"},{"email":"b@y.com"},{"email":"c@z.com"}]}'
    r._auto_note("http://t/api/Users", "GET", {"status": 200, "body": body})
    cls = {c.vuln_class for c in r.world.candidates.values()}
    assert "information_disclosure" in cls
    assert all(c.state == "noticed" for c in r.world.candidates.values())


def test_auto_note_idor_on_numeric_id():
    r = _reg()
    r._auto_note("http://t/api/Users/1", "GET", {"status": 200, "body": "{}"})
    assert any(c.vuln_class == "idor" for c in r.world.candidates.values())


def test_auto_note_sql_error():
    r = _reg()
    r._auto_note("http://t/rest/login", "POST",
                 {"status": 500, "body": "You have an error in your SQL syntax near"})
    assert any(c.vuln_class == "injection" for c in r.world.candidates.values())


def test_auto_note_ignores_boring_response():
    r = _reg()
    r._auto_note("http://t/", "GET", {"status": 200, "body": "<html>home</html>"})
    assert len(r.world.candidates) == 0


def test_note_dedup_same_endpoint_class():
    r = _reg()
    h = r.get_tool("note_finding").handler
    a = h({"endpoint": "GET /api/Users", "suspected_class": "idor", "why": "x"})
    b = h({"endpoint": "GET /api/Users", "suspected_class": "idor", "why": "y"})
    assert a["id"] == b["id"] and len(r.world.candidates) == 1
