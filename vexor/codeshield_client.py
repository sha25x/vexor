#!/usr/bin/env python3
"""
***REMOVED*** API Client

Connects to ***REMOVED***/DefectDojo to fetch security findings.
Handles authentication, token refresh, and all API endpoints.

Usage:
    client = ***REMOVED***()
    client.login("admin", "password")
    products = client.list_products()
    findings = client.get_findings("envoy_app")
"""

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict, Any, Union

import requests

# ============================================================================
# Configuration
# ============================================================================

***REMOVED*** = "https://***REMOVED******REMOVED***"
CONFIG_DIR = Path.home() / ".config" / "***REMOVED***"
TOKEN_FILE = CONFIG_DIR / "tokens.json"

# ============================================================================
# ***REMOVED*** Client
# ============================================================================

class ***REMOVED***:
    """
    Client for ***REMOVED*** API (wraps DefectDojo).
    
    Features:
    - Automatic token management (save/load/refresh)
    - Product listing and resolution
    - Findings fetching with filters
    - Engagement (scan history) access
    """
    
    def __init__(self, base_url: str = ***REMOVED***):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.token_expiry: Optional[datetime] = None
        
        # Try to load saved tokens
        self._load_tokens()
    
    # ========================================================================
    # Authentication
    # ========================================================================
    
    def login(self, username: str, password: str) -> bool:
        """
        Login to ***REMOVED*** and obtain tokens.
        
        Args:
            username: ***REMOVED*** username
            password: ***REMOVED*** password
            
        Returns:
            True if login successful
        """
        url = f"{self.base_url}/api/auth/login"
        
        try:
            resp = self.session.post(
                url,
                headers={"Content-Type": "application/json"},
                json={"username": username, "password": password},
                timeout=30
            )
            
            if resp.status_code == 200:
                data = resp.json()
                self.access_token = data.get("access_token")
                self.refresh_token = data.get("refresh_token")
                # Tokens typically expire in 15 minutes, refresh in 7 days
                self.token_expiry = datetime.now() + timedelta(minutes=14)
                self._save_tokens()
                return True
            else:
                print(f"Login failed: {resp.status_code} - {resp.text}")
                return False
                
        except requests.RequestException as e:
            print(f"Login error: {e}")
            return False
    
    def refresh_access_token(self) -> bool:
        """Refresh the access token using the refresh token."""
        if not self.refresh_token:
            return False
        
        url = f"{self.base_url}/api/auth/refresh"
        
        try:
            resp = self.session.post(
                url,
                headers={"Content-Type": "application/json"},
                json={"refresh_token": self.refresh_token},
                timeout=30
            )
            
            if resp.status_code == 200:
                data = resp.json()
                self.access_token = data.get("access_token")
                self.token_expiry = datetime.now() + timedelta(minutes=14)
                self._save_tokens()
                return True
            else:
                # Refresh token expired, need to re-login
                self.access_token = None
                self.refresh_token = None
                return False
                
        except requests.RequestException:
            return False
    
    def is_authenticated(self) -> bool:
        """Check if we have valid authentication."""
        if not self.access_token:
            return False
        
        # Check if token is about to expire
        if self.token_expiry and datetime.now() >= self.token_expiry:
            return self.refresh_access_token()
        
        return True
    
    def _get_headers(self) -> Dict[str, str]:
        """Get headers with authorization."""
        headers = {"Content-Type": "application/json"}
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers
    
    def _save_tokens(self):
        """Save tokens to config file."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        
        data = {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "token_expiry": self.token_expiry.isoformat() if self.token_expiry else None,
            "base_url": self.base_url
        }
        
        with open(TOKEN_FILE, 'w') as f:
            json.dump(data, f, indent=2)
        
        # Secure the file
        os.chmod(TOKEN_FILE, 0o600)
    
    def _load_tokens(self):
        """Load tokens from config file."""
        if not TOKEN_FILE.exists():
            return
        
        try:
            with open(TOKEN_FILE) as f:
                data = json.load(f)
            
            self.access_token = data.get("access_token")
            self.refresh_token = data.get("refresh_token")
            if data.get("token_expiry"):
                self.token_expiry = datetime.fromisoformat(data["token_expiry"])
            
            # Validate tokens are still usable
            if self.token_expiry and datetime.now() >= self.token_expiry:
                self.refresh_access_token()
                
        except (json.JSONDecodeError, KeyError):
            pass
    
    # ========================================================================
    # API Methods
    # ========================================================================
    
    def _request(self, method: str, endpoint: str, **kwargs) -> Optional[Dict]:
        """Make an authenticated API request."""
        if not self.is_authenticated():
            print("Not authenticated. Use login() first.")
            return None
        
        url = f"{self.base_url}{endpoint}"
        
        try:
            resp = self.session.request(
                method,
                url,
                headers=self._get_headers(),
                timeout=60,
                **kwargs
            )
            
            if resp.status_code == 401:
                # Token expired, try refresh
                if self.refresh_access_token():
                    resp = self.session.request(
                        method,
                        url,
                        headers=self._get_headers(),
                        timeout=60,
                        **kwargs
                    )
                else:
                    print("Session expired. Please login again.")
                    return None
            
            if resp.status_code >= 400:
                print(f"API error: {resp.status_code} - {resp.text[:200]}")
                return None
            
            return resp.json()
            
        except requests.RequestException as e:
            print(f"Request error: {e}")
            return None
    
    def list_products(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        List all products (projects) in ***REMOVED***
        
        Returns:
            List of products with id, name, findings_count
        """
        data = self._request("GET", f"/api/defectdojo/products?limit={limit}")
        
        if data and "results" in data:
            return data["results"]
        return []
    
    def resolve_project(self, repo_name: str = None, repo_url: str = None) -> Optional[Dict]:
        """
        Resolve a project name/URL to its DefectDojo product ID.
        
        Args:
            repo_name: Repository name (e.g., "envoy_app")
            repo_url: Full repository URL
            
        Returns:
            Dict with project_id, dd_product_id, repo_name, matched_by
        """
        params = {}
        if repo_name:
            params["repo_name"] = repo_name
        elif repo_url:
            params["repo_url"] = repo_url
        else:
            return None
        
        return self._request("GET", "/api/issues/resolve-project", params=params)
    
    def get_findings(
        self,
        product: Union[str, int],
        active: bool = True,
        severity: str = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Get findings for a product.
        
        Args:
            product: Product ID (int) or name (str)
            active: Only return active findings
            severity: Filter by severity (Critical, High, Medium, Low, Info)
            limit: Maximum findings to return
            
        Returns:
            List of findings
        """
        product_id = None
        
        # Resolve product name to ID if needed
        if isinstance(product, str):
            # First try resolve_project API
            resolved = self.resolve_project(repo_name=product)
            if resolved and resolved.get("dd_product_id"):
                product_id = resolved.get("dd_product_id")
            else:
                # Fallback: search products by name
                print(f"Could not resolve via API, searching products list...")
                products = self.list_products()
                for p in products:
                    p_name = p.get("name", "").lower()
                    # Match by exact name or partial match
                    if p_name == product.lower() or product.lower() in p_name:
                        product_id = p.get("id")
                        print(f"Found product: {p.get('name')} (ID: {product_id})")
                        break
                
                if not product_id:
                    print(f"Could not find product: {product}")
                    print("Available products:")
                    for p in products[:10]:
                        print(f"  - {p.get('name')} (ID: {p.get('id')})")
                    return []
        else:
            product_id = product
        
        # Validate product_id before making request
        if product_id is None:
            print(f"Error: product_id is None, cannot fetch findings")
            return []
        
        # Build query params
        params = [f"limit={limit}"]
        if active:
            params.append("active=true")
        if severity:
            params.append(f"severity={severity}")
        
        query = "&".join(params)
        data = self._request("GET", f"/api/defectdojo/products/{product_id}/findings?{query}")
        
        if data and "results" in data:
            return data["results"]
        elif data and isinstance(data, list):
            return data
        return []
    
    def get_baseline(self, project_name: str, branch: str = None, file_path: str = None) -> List[Dict[str, Any]]:
        """
        Get baseline findings for a project, optionally filtered by branch.
        
        Args:
            project_name: Project name (e.g., "envoy_app")
            branch: Branch name (e.g., "multi-gw-dev-gwpro", "main", "develop")
                    If different branches are different apps, this is REQUIRED
            file_path: Optional file path filter
            
        Returns:
            List of baseline findings
        
        Note:
            For repos where different branches represent different applications,
            always specify the branch to get the correct baseline.
        """
        # Build the full project identifier
        if branch:
            # Format: project_name@branch:branch_name
            project_ref = f"{project_name}@branch:{branch}"
        else:
            project_ref = project_name
        
        endpoint = f"/api/issues/baseline/{project_ref}"
        if file_path:
            endpoint += f"?file_path={file_path}"
        
        data = self._request("GET", endpoint)
        
        if data and isinstance(data, list):
            return data
        elif data and "results" in data:
            return data["results"]
        return []
    
    def list_branches(self, project_name: str) -> List[str]:
        """
        List available branches for a project.
        
        This helps users discover which branches exist when a repo
        has multiple applications in different branches.
        
        Args:
            project_name: Project name (e.g., "envoy_app")
            
        Returns:
            List of branch names
        """
        # Try to get branches from scans
        scans = self.list_scans(product=project_name, limit=50)
        
        branches = set()
        for scan in scans:
            # Extract branch from scan metadata
            repo = scan.get('repository', '') or scan.get('repo', '')
            if '@branch:' in repo:
                branch = repo.split('@branch:')[1]
                branches.add(branch)
            
            # Also check commit field
            commit = scan.get('commit', '') or scan.get('branch', '')
            if commit and not commit.startswith('sha'):
                branches.add(commit.replace('branch:', ''))
        
        return sorted(list(branches))
    
    def get_engagements(self, product_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Get engagements (scan history) for a product.
        
        Args:
            product_id: DefectDojo product ID
            limit: Maximum engagements to return
            
        Returns:
            List of engagements
        """
        data = self._request("GET", f"/api/defectdojo/products/{product_id}/engagements?limit={limit}")
        
        if data and "results" in data:
            return data["results"]
        return []
    
    def get_engagement_findings(self, engagement_id: int, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get findings for a specific engagement (scan).
        
        Args:
            engagement_id: Engagement ID
            limit: Maximum findings to return
            
        Returns:
            List of findings for this engagement
        """
        data = self._request("GET", f"/api/defectdojo/engagements/{engagement_id}/findings?limit={limit}")
        
        if data and "results" in data:
            return data["results"]
        return []
    
    def get_scan_report(self, scan_id: str) -> Optional[str]:
        """
        Download the enriched markdown report for a specific scan.
        
        This is the recommended way to get findings - the report contains
        ***REMOVED*** enrichment data (entry points, taint chains, impact analysis).
        
        Args:
            scan_id: The scan ID (e.g., from engagement or scan list)
            
        Returns:
            Markdown report content, or None on error
        """
        if not self.is_authenticated():
            print("Not authenticated. Use login() first.")
            return None
        
        url = f"{self.base_url}/api/scan/report/{scan_id}"
        
        try:
            resp = self.session.get(
                url,
                headers=self._get_headers(),
                timeout=120  # Reports can be large
            )
            
            if resp.status_code == 401:
                if self.refresh_access_token():
                    resp = self.session.get(
                        url,
                        headers=self._get_headers(),
                        timeout=120
                    )
                else:
                    print("Session expired. Please login again.")
                    return None
            
            if resp.status_code >= 400:
                print(f"API error: {resp.status_code} - {resp.text[:200]}")
                return None
            
            return resp.text
            
        except requests.RequestException as e:
            print(f"Request error: {e}")
            return None
    
    def list_scans(self, product: Union[str, int] = None, limit: int = 20) -> List[Dict[str, Any]]:
        """
        List available scans, optionally filtered by product.
        
        Args:
            product: Optional product name or ID to filter
            limit: Maximum scans to return
            
        Returns:
            List of scans with id, status, created_at, product info
        """
        endpoint = f"/api/scan?limit={limit}"
        
        if product:
            if isinstance(product, int):
                endpoint += f"&product_id={product}"
            else:
                # Resolve product name to ID
                resolved = self.resolve_project(repo_name=product)
                if resolved and resolved.get("dd_product_id"):
                    endpoint += f"&product_id={resolved['dd_product_id']}"
        
        data = self._request("GET", endpoint)
        
        if data and "results" in data:
            return data["results"]
        elif data and isinstance(data, list):
            return data
        return []
    
    def get_latest_scan_report(self, product: Union[str, int]) -> Optional[str]:
        """
        Get the report for the most recent scan of a product.
        
        This is a convenience method that:
        1. Lists scans for the product
        2. Finds the most recent completed scan
        3. Downloads its report
        
        Args:
            product: Product name or ID
            
        Returns:
            Markdown report content, or None if not found
        """
        scans = self.list_scans(product=product, limit=10)
        
        if not scans:
            print(f"No scans found for product: {product}")
            return None
        
        # Find the most recent completed scan
        for scan in scans:
            status = scan.get("status", "").lower()
            if status in ("completed", "success", "done"):
                scan_id = scan.get("id") or scan.get("scan_id")
                if scan_id:
                    print(f"Downloading report for scan {scan_id}...")
                    return self.get_scan_report(str(scan_id))
        
        # If no completed scan, try the first one anyway
        scan_id = scans[0].get("id") or scans[0].get("scan_id")
        if scan_id:
            print(f"Downloading report for scan {scan_id}...")
            return self.get_scan_report(str(scan_id))
        
        print("No valid scan ID found")
        return None
    
    # ========================================================================
    # Convenience Methods
    # ========================================================================
    
    def get_findings_summary(self, findings: List[Dict]) -> Dict[str, int]:
        """Get a summary of findings by severity."""
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        
        for f in findings:
            sev = f.get("severity", "Unknown")
            if sev in summary:
                summary[sev] += 1
        
        return summary
    
    def get_findings_by_cwe(self, findings: List[Dict]) -> Dict[str, List[Dict]]:
        """Group findings by CWE ID."""
        by_cwe = {}
        
        for f in findings:
            cwe = f.get("cwe")
            if cwe:
                cwe_str = f"CWE-{cwe}"
                if cwe_str not in by_cwe:
                    by_cwe[cwe_str] = []
                by_cwe[cwe_str].append(f)
        
        return by_cwe
    
    def format_finding(self, finding: Dict) -> str:
        """Format a single finding for display."""
        sev = finding.get("severity", "?")
        title = finding.get("title", "Unknown")[:50]
        file_path = finding.get("file_path") or finding.get("sast_source_file_path", "?")
        line = finding.get("line") or finding.get("sast_source_line", "?")
        cwe = finding.get("cwe", "")
        
        cwe_str = f" (CWE-{cwe})" if cwe else ""
        return f"[{sev:8}] {title}{cwe_str}\n           {file_path}:{line}"


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import argparse
    import getpass
    
    parser = argparse.ArgumentParser(description="***REMOVED*** CLI")
    parser.add_argument("command", choices=["login", "products", "findings", "baseline", "scans", "report"])
    parser.add_argument("--product", "-p", help="Product name or ID")
    parser.add_argument("--scan-id", "-s", help="Scan ID for report download")
    parser.add_argument("--severity", help="Filter by severity")
    parser.add_argument("--output", "-o", help="Output file")
    
    args = parser.parse_args()
    
    client = ***REMOVED***()
    
    if args.command == "login":
        username = input("Username: ")
        password = getpass.getpass("Password: ")
        if client.login(username, password):
            print("Login successful! Tokens saved.")
        else:
            print("Login failed.")
    
    elif args.command == "products":
        if not client.is_authenticated():
            print("Not authenticated. Run: python ***REMOVED*** login")
        else:
            products = client.list_products()
            print(f"\nFound {len(products)} products:\n")
            for p in products:
                print(f"  {p.get('id'):4} | {p.get('name'):40} | {p.get('findings_count', 0):4} findings")
    
    elif args.command == "scans":
        if not client.is_authenticated():
            print("Not authenticated. Run: python ***REMOVED*** login")
        else:
            scans = client.list_scans(product=args.product, limit=20)
            print(f"\nFound {len(scans)} scans:\n")
            for s in scans:
                scan_id = s.get('id') or s.get('scan_id')
                status = s.get('status', '?')
                created = s.get('created_at', s.get('created', '?'))[:19] if s.get('created_at') or s.get('created') else '?'
                product = s.get('product_name', s.get('product', '?'))
                print(f"  {scan_id:8} | {status:12} | {created} | {product}")
    
    elif args.command == "report":
        if not client.is_authenticated():
            print("Not authenticated. Run: python ***REMOVED*** login")
        elif args.scan_id:
            report = client.get_scan_report(args.scan_id)
            if report:
                if args.output:
                    with open(args.output, 'w') as f:
                        f.write(report)
                    print(f"Report saved to: {args.output}")
                else:
                    print(report[:5000])
                    if len(report) > 5000:
                        print(f"\n... [{len(report) - 5000} more chars, use -o to save]")
        elif args.product:
            report = client.get_latest_scan_report(args.product)
            if report:
                if args.output:
                    with open(args.output, 'w') as f:
                        f.write(report)
                    print(f"Report saved to: {args.output}")
                else:
                    print(report[:5000])
                    if len(report) > 5000:
                        print(f"\n... [{len(report) - 5000} more chars, use -o to save]")
        else:
            print("--scan-id or --product required for report command")
    
    elif args.command == "findings":
        if not args.product:
            print("--product required")
        elif not client.is_authenticated():
            print("Not authenticated. Run: python ***REMOVED*** login")
        else:
            findings = client.get_findings(args.product, severity=args.severity)
            summary = client.get_findings_summary(findings)
            
            print(f"\nFetched {len(findings)} findings:")
            print(f"  Critical: {summary['Critical']}, High: {summary['High']}, "
                  f"Medium: {summary['Medium']}, Low: {summary['Low']}")
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(findings, f, indent=2)
                print(f"\nSaved to: {args.output}")
            else:
                print("\nTop 10 findings:")
                for f in findings[:10]:
                    print(f"  {client.format_finding(f)}")
    
    elif args.command == "baseline":
        if not args.product:
            print("--product required")
        elif not client.is_authenticated():
            print("Not authenticated. Run: python ***REMOVED*** login")
        else:
            findings = client.get_baseline(args.product)
            print(f"\nBaseline: {len(findings)} findings")
