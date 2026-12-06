"""NVD API v2 client — lookup CVEs by product keyword + version.

No external dependency beyond requests (already installed).
Rate limit: 5 req/30s without API key, 50 req/30s with.
Set NVD_API_KEY env var for higher throughput.
"""
import logging
import os
import time
from typing import Any

import requests

log = logging.getLogger(__name__)

_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_EPSS_BASE = "https://api.first.org/data/v1/epss"
_API_KEY = os.environ.get("NVD_API_KEY", "")
# ponytail: simple rate limiter. Ceiling: doesn't track per-window, just
# enforces min gap. Upgrade: sliding window counter.
_MIN_GAP = 0.6 if not _API_KEY else 0.1
_last_call = 0.0


def _throttle():
    global _last_call
    wait = _MIN_GAP - (time.monotonic() - _last_call)
    if wait > 0:
        time.sleep(wait)
    _last_call = time.monotonic()


def lookup(product: str, version: str, max_results: int = 10) -> dict[str, Any]:
    """Search NVD for CVEs matching a product keyword + version.

    Returns {product, version, cves: [{id, description, severity, epss}], error?}.
    """
    _throttle()
    headers = {}
    if _API_KEY:
        headers["apiKey"] = _API_KEY

    params = {
        "keywordSearch": f"{product} {version}",
        "resultsPerPage": min(max_results, 20),
    }

    try:
        resp = requests.get(_NVD_BASE, params=params, headers=headers, timeout=15)
        if resp.status_code == 403:
            return {"product": product, "version": version, "cves": [],
                    "error": "NVD rate limit — set NVD_API_KEY for higher throughput"}
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        log.debug(f"NVD lookup failed for {product} {version}: {e}")
        return {"product": product, "version": version, "cves": [], "error": str(e)}

    cves = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        # Extract CVSS severity
        severity = "unknown"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss = metrics[key][0].get("cvssData", {})
                severity = cvss.get("baseSeverity", severity)
                break

        cves.append({
            "id": cve_id,
            "description": desc[:300],
            "severity": severity,
            "published": cve.get("published", ""),
        })

    # Batch EPSS lookup for discovered CVEs
    if cves:
        epss_map = _batch_epss([c["id"] for c in cves])
        for c in cves:
            c["epss"] = epss_map.get(c["id"], 0.0)

    return {"product": product, "version": version, "cves": cves}


def _batch_epss(cve_ids: list[str]) -> dict[str, float]:
    """Fetch EPSS scores for a batch of CVE IDs."""
    try:
        resp = requests.get(_EPSS_BASE, params={"cve": ",".join(cve_ids)}, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        return {d["cve"]: float(d.get("epss", 0)) for d in data.get("data", [])}
    except Exception as e:
        log.debug(f"EPSS batch lookup failed: {e}")
        return {}


def lookup_many(products: list[tuple[str, str]], max_per: int = 5) -> list[dict]:
    """Lookup CVEs for multiple (product, version) pairs. Returns list of results."""
    results = []
    for product, version in products:
        results.append(lookup(product, version, max_results=max_per))
    return results
