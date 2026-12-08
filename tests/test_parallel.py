"""Tests for parallel sub-agent support: merge-on-save, CVE lookup, scan_endpoint."""
import json
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from vexor.engagement import Engagement, _merge_worlds


# ── Merge-on-save tests ──

class TestMergeWorlds:
    def test_disjoint_facts_merged(self):
        disk = {"facts": {"a:1": {"category": "a", "key": "1", "value": "disk"}}}
        ours = {"facts": {"b:2": {"category": "b", "key": "2", "value": "ours"}}}
        merged = _merge_worlds(disk, ours)
        assert "a:1" in merged["facts"]
        assert "b:2" in merged["facts"]

    def test_overlapping_facts_ours_wins(self):
        disk = {"facts": {"a:1": {"category": "a", "key": "1", "value": "old"}}}
        ours = {"facts": {"a:1": {"category": "a", "key": "1", "value": "new"}}}
        merged = _merge_worlds(disk, ours)
        assert merged["facts"]["a:1"]["value"] == "new"

    def test_endpoints_union(self):
        disk = {"endpoints": ["GET /a", "GET /b"]}
        ours = {"endpoints": ["GET /b", "GET /c"]}
        merged = _merge_worlds(disk, ours)
        assert set(merged["endpoints"]) == {"GET /a", "GET /b", "GET /c"}

    def test_candidates_higher_state_wins(self):
        disk = {"candidates": {"c1": {"state": "new", "vuln_class": "idor"}}}
        ours = {"candidates": {"c1": {"state": "confirmed", "vuln_class": "idor"}}}
        merged = _merge_worlds(disk, ours)
        assert merged["candidates"]["c1"]["state"] == "confirmed"

    def test_candidates_disk_higher_state_kept(self):
        disk = {"candidates": {"c1": {"state": "confirmed", "vuln_class": "idor"}}}
        ours = {"candidates": {"c1": {"state": "testing", "vuln_class": "idor"}}}
        merged = _merge_worlds(disk, ours)
        assert merged["candidates"]["c1"]["state"] == "confirmed"

    def test_test_ledger_deduped(self):
        rec = {"asset": "/api", "technique": "idor", "timestamp": "2026-01-01T00:00:00"}
        disk = {"test_ledger": [rec]}
        ours = {"test_ledger": [rec, {"asset": "/api", "technique": "sqli", "timestamp": "2026-01-01T00:01:00"}]}
        merged = _merge_worlds(disk, ours)
        assert len(merged["test_ledger"]) == 2

    def test_sets_union(self):
        disk = {"failed_approaches": ["a", "b"], "tested_techniques": ["x"]}
        ours = {"failed_approaches": ["b", "c"], "tested_techniques": ["x", "y"]}
        merged = _merge_worlds(disk, ours)
        assert set(merged["failed_approaches"]) == {"a", "b", "c"}
        assert set(merged["tested_techniques"]) == {"x", "y"}

    def test_scalars_ours_wins(self):
        disk = {"current_phase": "recon", "summary": "old"}
        ours = {"current_phase": "exploit", "summary": "new"}
        merged = _merge_worlds(disk, ours)
        assert merged["current_phase"] == "exploit"
        assert merged["summary"] == "new"


class TestMergeOnSave:
    def test_concurrent_save_merges(self, tmp_path):
        eng = Engagement.create(title="merge-test", target="http://t.com", root=tmp_path)
        # Save initial state
        eng.save_world({"facts": {"a:1": {"value": "first"}}, "endpoints": ["GET /a"]})
        gen_after_first = eng._world_generation

        # Simulate another writer bumping the generation
        disk = eng.load_world()
        disk["facts"]["b:2"] = {"value": "second_writer"}
        disk["endpoints"].append("GET /b")
        disk["_generation"] = gen_after_first + 1
        Engagement._atomic_write(eng._world_path(), json.dumps(disk, default=str))

        # Our save should merge, not crash
        eng.save_world({"facts": {"c:3": {"value": "our_new"}}, "endpoints": ["GET /a", "GET /c"]})
        result = eng.load_world()

        # All three writers' data should be present
        assert "a:1" in result["facts"]
        assert "b:2" in result["facts"]
        assert "c:3" in result["facts"]
        assert "GET /a" in result["endpoints"]
        assert "GET /b" in result["endpoints"]
        assert "GET /c" in result["endpoints"]


# ── CVE lookup tests ──

class TestCVELookup:
    @patch("vexor.cve.nvd.requests.get")
    def test_lookup_parses_nvd_response(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2023-1234",
                    "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
                    "published": "2023-01-01",
                }
            }]
        }
        # Second call is EPSS
        mock_epss = MagicMock()
        mock_epss.status_code = 200
        mock_epss.raise_for_status = MagicMock()
        mock_epss.json.return_value = {"data": [{"cve": "CVE-2023-1234", "epss": "0.5"}]}
        mock_get.side_effect = [mock_resp, mock_epss]

        from vexor.cve import lookup
        result = lookup("jquery", "1.7.1")
        assert result["product"] == "jquery"
        assert len(result["cves"]) == 1
        assert result["cves"][0]["id"] == "CVE-2023-1234"
        assert result["cves"][0]["severity"] == "HIGH"
        assert result["cves"][0]["epss"] == 0.5

    @patch("vexor.cve.nvd.requests.get")
    def test_lookup_handles_api_error(self, mock_get):
        mock_get.side_effect = Exception("connection refused")
        from vexor.cve import lookup
        result = lookup("jquery", "1.7.1")
        assert result["cves"] == []
        assert "error" in result


# ── Internal testers library tests ──

class TestTestersLibrary:
    def test_all_techniques_loadable(self):
        from vexor.testers import VALID_TECHNIQUES, load_prompt
        for tech in VALID_TECHNIQUES:
            prompt = load_prompt(tech)
            assert len(prompt) > 100, f"Prompt for {tech} too short"

    def test_validation_rejects_empty_report(self):
        from vexor.testers import validate_test_report
        result = validate_test_report({"findings": [], "negatives": [], "coverage": {}})
        assert result["accepted"] is False

    def test_validation_accepts_valid_report(self):
        from vexor.testers import validate_test_report
        result = validate_test_report({
            "technique": "idor", "endpoint": "/api/users",
            "findings": [{"verification_status": "confirmed", "evidence_receipt": "r-001"}],
            "negatives": [],
            "coverage": {"requests_made": 5},
        })
        assert result["accepted"] is True


# ── Inventory tool tests ──

class TestInventory:
    def test_inventory_returns_structured_graph(self):
        from vexor.world_model import WorldModel
        w = WorldModel()
        w.target = "example.com"
        w.current_phase = "recon"
        ep_id = w._add_node("endpoint", "GET /api/users", label="GET /api/users")
        inp_id = w._add_node("input", "id_param", label="?id= parameter")
        sink_id = w._add_node("sink", "sql_query", label="SQL query")
        tech_id = w._add_node("technology", "express", label="Express 4.18")
        w.add_edge(inp_id, sink_id, "flows_to")
        w.add_edge(ep_id, inp_id, "has_input")
        # Should find chain: input → sink
        chains = w.find_chains()
        assert len(chains) >= 1
        assert chains[0] == [inp_id, sink_id]

    def test_inventory_mermaid_output(self):
        from vexor.world_model import WorldModel
        w = WorldModel()
        w.target = "example.com"
        ep_id = w._add_node("endpoint", "GET /api/users", label="GET /api/users")
        tech_id = w._add_node("technology", "django", label="Django 4.2")
        w.add_edge(ep_id, tech_id, "controls")
        # Verify nodes and edges exist for mermaid rendering
        assert len(w.nodes) == 2
        assert len(w.edges) == 1
