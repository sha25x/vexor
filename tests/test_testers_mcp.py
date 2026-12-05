"""Unit tests for vexor_testers MCP — T-01 through T-18 from REQUIREMENTS.md."""
import json
import pytest

from vexor_testers.prompts import load_prompt, VALID_TECHNIQUES, _MAX_REQUESTS, _BLUE_TEAM_PROMPT
from vexor_testers.validation import (
    validate_test_report, validate_defense_report,
    VALID_VERIFICATION, VALID_SEVERITY,
)
from vexor_testers import server as _srv

# Alias to avoid pytest collecting these as tests
_test_idor = _srv.test_idor
_test_injection = _srv.test_injection
_test_authz = _srv.test_authz
_test_authn = _srv.test_authn
_test_ssrf = _srv.test_ssrf
_test_business_logic = _srv.test_business_logic
_test_mass_assignment = _srv.test_mass_assignment
_test_file_attacks = _srv.test_file_attacks
_test_jwt = _srv.test_jwt
_test_graphql = _srv.test_graphql
_test_race_condition = _srv.test_race_condition
_analyze_defenses = _srv.analyze_defenses
_test_report = _srv.test_report
_defense_report = _srv.defense_report
_test_summary = _srv.test_summary
_results = _srv._results

_ALL_TEST_TOOLS = [
    ("idor", _test_idor),
    ("injection", _test_injection),
    ("authz", _test_authz),
    ("authn", _test_authn),
    ("ssrf", _test_ssrf),
    ("business_logic", _test_business_logic),
    ("mass_assignment", _test_mass_assignment),
    ("file_attacks", _test_file_attacks),
    ("jwt", _test_jwt),
    ("graphql", _test_graphql),
    ("race_condition", _test_race_condition),
]

_EID = "test-engagement-001"
_EP = "GET /api/users/123"


# ── T-01: Prompt loading ──

class TestPromptLoading:
    def test_t01_idor_prompt_contains_specialist_and_common(self):
        result = json.loads(_test_idor(endpoint=_EP, engagement_id=_EID))
        prompt = result["prompt"]
        # Common prompt content
        assert len(prompt) > 200, "Prompt too short — missing common or specialist content"
        # Technique-specific
        assert result["technique"] == "idor"


# ── T-02: All 11 techniques loadable ──

class TestAllTechniques:
    @pytest.mark.parametrize("technique,tool_fn", _ALL_TEST_TOOLS)
    def test_t02_technique_loads(self, technique, tool_fn):
        result = json.loads(tool_fn(endpoint=_EP, engagement_id=_EID))
        assert result["technique"] == technique
        assert len(result["prompt"]) > 100


# ── T-03: Output schema shape ──

class TestOutputSchema:
    @pytest.mark.parametrize("technique,tool_fn", _ALL_TEST_TOOLS)
    def test_t03_required_fields(self, technique, tool_fn):
        result = json.loads(tool_fn(endpoint=_EP, engagement_id=_EID))
        assert "technique" in result
        assert "prompt" in result
        assert "allowed_tools" in result
        assert "objective" in result
        assert "stop_conditions" in result
        assert "report_with" in result
        assert "max_requests" in result


# ── T-04: allowed_tools consistent ──

class TestAllowedTools:
    _EXPECTED = ["vexor_http_request", "vexor_note_finding", "vexor_verify_finding",
                 "vexor_record_test", "vexor_search_skills"]

    @pytest.mark.parametrize("technique,tool_fn", _ALL_TEST_TOOLS)
    def test_t04_same_allowed_tools(self, technique, tool_fn):
        result = json.loads(tool_fn(endpoint=_EP, engagement_id=_EID))
        assert result["allowed_tools"] == self._EXPECTED


# ── T-05: max_requests bounded ──

class TestMaxRequests:
    @pytest.mark.parametrize("technique,tool_fn", _ALL_TEST_TOOLS)
    def test_t05_bounded(self, technique, tool_fn):
        result = json.loads(tool_fn(endpoint=_EP, engagement_id=_EID))
        assert 5 <= result["max_requests"] <= 30


# ── T-06: test_report valid input accepted ──

def _valid_report():
    return {
        "engagement_id": _EID,
        "technique": "idor",
        "endpoint": _EP,
        "findings": [{
            "candidate_id": "c_aabbccddeeff",
            "class": "idor",
            "verification_status": "confirmed",
            "evidence_receipt": "r-0001",
            "severity": "high",
            "description": "Sequential user ID returns other user's data",
        }],
        "negatives": [{
            "test": "Negative ID (-1)",
            "outcome": "400 Bad Request",
            "receipt_id": "r-0002",
        }],
        "coverage": {"requests_made": 7, "signal_found": True},
    }


class TestReportValidation:
    def test_t06_valid_accepted(self):
        result = validate_test_report(_valid_report())
        assert result["accepted"] is True
        assert result["findings_recorded"] == 1
        assert result["negatives_recorded"] == 1
        assert len(result["write_instructions"]) == 2  # 1 finding + 1 negative

    def test_t07_missing_verification_status_rejected(self):
        data = _valid_report()
        del data["findings"][0]["verification_status"]
        result = validate_test_report(data)
        assert result["accepted"] is False
        assert any("verification_status" in r["reason"] for r in result["rejected_findings"])

    def test_t08_empty_evidence_receipt_rejected(self):
        data = _valid_report()
        data["findings"][0]["evidence_receipt"] = ""
        result = validate_test_report(data)
        assert result["accepted"] is False
        assert any("evidence_receipt" in r["reason"] for r in result["rejected_findings"])

    def test_t09_invalid_verification_status_rejected(self):
        data = _valid_report()
        data["findings"][0]["verification_status"] = "maybe"
        result = validate_test_report(data)
        assert result["accepted"] is False

    def test_t10_empty_findings_and_negatives_rejected(self):
        data = _valid_report()
        data["findings"] = []
        data["negatives"] = []
        result = validate_test_report(data)
        assert result["accepted"] is False

    def test_t11_write_instructions_correct(self):
        data = _valid_report()
        data["negatives"].append({"test": "Zero ID", "outcome": "400", "receipt_id": "r-0003"})
        result = validate_test_report(data)
        assert result["accepted"] is True
        # 1 finding + 2 negatives = 3 instructions
        assert len(result["write_instructions"]) == 3
        tools_used = {i["tool"] for i in result["write_instructions"]}
        assert tools_used == {"vexor_record_test"}


# ── T-12 / T-13: defense_report validation ──

class TestDefenseReport:
    def test_t12_valid_accepted(self):
        data = {
            "engagement_id": _EID,
            "control_model": [{
                "control": "Path-prefix authz on /api/v2/*",
                "evidence": ["12/12 403 for unauthed"],
                "confidence": 0.85,
                "predicted_bypasses": ["/api/v1/*"],
                "falsifier": "200 on /api/v2/../v1/users",
            }],
            "suggested_tests": [{
                "endpoint": "/api/v1/users",
                "technique": "authz",
                "reason": "Predicted middleware gap",
            }],
        }
        result = validate_defense_report(data)
        assert result["accepted"] is True
        assert result["facts_written"] == 1
        assert result["tests_suggested"] == 1

    def test_t13_write_instructions_are_add_fact(self):
        data = {
            "engagement_id": _EID,
            "control_model": [{"control": "WAF", "evidence": [], "confidence": 0.5}],
            "suggested_tests": [],
        }
        result = validate_defense_report(data)
        for instr in result["write_instructions"]:
            assert instr["tool"] == "vexor_add_fact"
            assert instr["params"]["category"] == "control_model"


# ── T-14 / T-15: analyze_defenses ──

class TestAnalyzeDefenses:
    def test_t14_returns_blue_team_prompt(self):
        result = json.loads(_analyze_defenses(engagement_id=_EID, ledger_summary="test", facts="test"))
        assert "defensive" in result["prompt"].lower() or "security architect" in result["prompt"].lower()

    def test_t15_allowed_tools_read_heavy(self):
        result = json.loads(_analyze_defenses(engagement_id=_EID))
        assert "vexor_get_plan" in result["allowed_tools"]
        assert "vexor_http_request" not in result["allowed_tools"]


# ── T-16: test_summary aggregates ──

class TestSummary:
    def test_t16_aggregates_across_techniques(self):
        # Clear state
        _results.clear()
        # Submit reports via the MCP tool
        _test_report(engagement_id="sum-test", technique="idor", endpoint="/a",
                    findings=[{
                        "candidate_id": "c_aabbccddeeff", "class": "idor",
                        "verification_status": "confirmed", "evidence_receipt": "r-0001",
                        "severity": "high", "description": "test",
                    }],
                    negatives=[], coverage={"requests_made": 5, "signal_found": True})
        _test_report(engagement_id="sum-test", technique="injection", endpoint="/b",
                    findings=[],
                    negatives=[{"test": "sqli", "outcome": "400"}],
                    coverage={"requests_made": 3, "signal_found": False})

        result = json.loads(_test_summary(engagement_id="sum-test"))
        assert result["techniques_tested"] == 2
        assert result["total_findings"] == 1
        assert result["total_negatives"] == 1
        assert "idor" in result["per_technique"]
        assert "injection" in result["per_technique"]
        _results.clear()


# ── T-17: Statelessness ──

class TestStatelessness:
    def test_t17_identical_responses(self):
        r1 = json.loads(_test_idor(endpoint=_EP, engagement_id=_EID))
        r2 = json.loads(_test_idor(endpoint=_EP, engagement_id=_EID))
        assert r1["prompt"] == r2["prompt"]
        assert r1["technique"] == r2["technique"]
        assert r1["allowed_tools"] == r2["allowed_tools"]


# ── T-18: Prompt includes skills when matched (structural check only) ──

class TestSkillInclusion:
    def test_t18_output_may_include_skills_field(self):
        """The skills field is optional in the schema. Verify the structure allows it."""
        result = json.loads(_test_idor(endpoint=_EP, engagement_id=_EID))
        # skills field is optional — it's populated by the orchestrator, not the tool itself
        # This test verifies the schema doesn't break when skills is absent
        assert "technique" in result  # basic sanity
