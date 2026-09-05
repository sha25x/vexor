#!/usr/bin/env python3
"""
Target Configuration Module - Enhanced Multi-Auth Support

Manages target URL, authentication, and scope for active pentesting.
Supports modern multi-token auth patterns and Burp Suite MCP integration.

Modern apps use multiple auth mechanisms:
- JWT access token (Authorization: Bearer)
- CSRF token (X-CSRF-Token)
- Session cookie
- API keys
- Tenant/Org ID headers
- Custom headers

Usage:
    target = Target("https://api.example.com")
    
    # Add multiple auth headers (modern pattern)
    target.add_auth("bearer", "eyJhbGciOiJIUzI1NiIs...")
    target.add_auth("csrf", "abc123", header="X-CSRF-Token")
    target.add_auth("cookie", "session=xyz", cookie_name="session")
    target.add_auth("header", "tenant-123", header="X-Tenant-ID")
    
    # Or import from Burp
    target.import_from_burp(request_data)
    
    response = target.request("GET", "/api/users")
"""

import base64
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatch
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple, Union
from urllib.parse import urljoin, urlparse, parse_qs

import requests

# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class AuthToken:
    """Represents a single authentication token/header."""
    name: str              # Identifier for this auth (e.g., "jwt", "csrf", "session")
    auth_type: str         # bearer, cookie, header, basic, api_key
    value: str             # The actual token/credential value
    header_name: str = ""  # Header name if type is header/bearer/api_key
    cookie_name: str = ""  # Cookie name if type is cookie
    description: str = ""  # Human-readable description
    expires_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "auth_type": self.auth_type,
            "value": self.value,
            "header_name": self.header_name,
            "cookie_name": self.cookie_name,
            "description": self.description,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthToken":
        expires = None
        if data.get("expires_at"):
            expires = datetime.fromisoformat(data["expires_at"])
        return cls(
            name=data["name"],
            auth_type=data["auth_type"],
            value=data["value"],
            header_name=data.get("header_name", ""),
            cookie_name=data.get("cookie_name", ""),
            description=data.get("description", ""),
            expires_at=expires,
        )


@dataclass
class RequestLog:
    """Log entry for a request/response."""
    timestamp: datetime
    method: str
    url: str
    status_code: int
    response_time: float  # seconds
    request_headers: Dict[str, str]
    request_body: Optional[str]
    response_headers: Dict[str, str]
    response_body: str
    error: Optional[str] = None


@dataclass
class FingerprintResult:
    """Result of target fingerprinting."""
    server: str = ""
    technologies: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: List[str] = field(default_factory=list)
    security_headers: Dict[str, bool] = field(default_factory=dict)
    endpoints_found: List[str] = field(default_factory=list)
    
    def to_tech_stack(self) -> List[str]:
        """Convert to tech stack list for skill matching."""
        stack = []
        stack.extend(self.technologies)
        stack.extend(self.frameworks)
        
        if "nginx" in self.server.lower():
            stack.append("nginx")
        elif "apache" in self.server.lower():
            stack.append("apache")
        elif "iis" in self.server.lower():
            stack.append("iis")
        
        return list(set(stack))


# ============================================================================
# Burp MCP Integration
# ============================================================================

class BurpIntegration:
    """
    Integration with Burp Suite via MCP.
    
    Uses Burp MCP server to:
    - Import requests/auth from Burp proxy history
    - Send requests through Burp for interception
    - Access Burp scanner findings
    """
    
    def __init__(self, mcp_client=None):
        self.mcp_client = mcp_client
        self.enabled = False
        self.proxy_url = "http://127.0.0.1:8080"  # Default Burp proxy
    
    def configure(self, proxy_url: str = None, mcp_client=None):
        """Configure Burp integration."""
        if proxy_url:
            self.proxy_url = proxy_url
        if mcp_client:
            self.mcp_client = mcp_client
        self.enabled = True
    
    def get_proxy_config(self) -> Dict[str, str]:
        """Get requests proxy config to route through Burp."""
        if not self.enabled:
            return {}
        return {
            "http": self.proxy_url,
            "https": self.proxy_url,
        }
    
    async def get_proxy_history(self, filter_host: str = None) -> List[Dict]:
        """
        Get requests from Burp proxy history via MCP.
        
        Requires burp-mcp server to be configured.
        """
        if not self.mcp_client:
            return []
        
        try:
            # Call Burp MCP tool
            result = await self.mcp_client.call_tool(
                "burp_get_proxy_history",
                {"filter_host": filter_host} if filter_host else {}
            )
            return result.get("history", [])
        except Exception as e:
            print(f"Burp MCP error: {e}")
            return []
    
    async def send_to_repeater(self, request: Dict) -> Dict:
        """Send a request to Burp Repeater via MCP."""
        if not self.mcp_client:
            return {"error": "MCP client not configured"}
        
        try:
            return await self.mcp_client.call_tool(
                "burp_send_to_repeater",
                {"request": request}
            )
        except Exception as e:
            return {"error": str(e)}
    
    async def get_scanner_issues(self, host: str = None) -> List[Dict]:
        """Get Burp scanner issues via MCP."""
        if not self.mcp_client:
            return []
        
        try:
            result = await self.mcp_client.call_tool(
                "burp_get_scanner_issues",
                {"host": host} if host else {}
            )
            return result.get("issues", [])
        except Exception as e:
            print(f"Burp MCP error: {e}")
            return []
    
    def parse_burp_request(self, raw_request: str) -> Dict[str, Any]:
        """
        Parse a raw HTTP request from Burp.
        
        Returns dict with: method, path, headers, cookies, body
        """
        lines = raw_request.split('\n')
        if not lines:
            return {}
        
        # Parse request line
        request_line = lines[0].strip()
        parts = request_line.split(' ')
        if len(parts) < 2:
            return {}
        
        method = parts[0]
        path = parts[1]
        
        # Parse headers
        headers = {}
        cookies = {}
        body_start = 0
        
        for i, line in enumerate(lines[1:], 1):
            line = line.strip()
            if not line:
                body_start = i + 1
                break
            
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip()
                value = value.strip()
                headers[key] = value
                
                # Extract cookies
                if key.lower() == 'cookie':
                    for cookie in value.split(';'):
                        if '=' in cookie:
                            cname, cvalue = cookie.strip().split('=', 1)
                            cookies[cname] = cvalue
        
        # Get body
        body = '\n'.join(lines[body_start:]).strip() if body_start < len(lines) else ""
        
        return {
            "method": method,
            "path": path,
            "headers": headers,
            "cookies": cookies,
            "body": body,
        }


# ============================================================================
# Target Configuration
# ============================================================================

class Target:
    """
    Manages target configuration with multi-auth support.
    
    Features:
    - Multiple simultaneous auth tokens (JWT + CSRF + Session + custom)
    - Burp Suite MCP integration
    - Import auth from Burp proxy history
    - Scope management
    - Request/response logging
    - Fingerprinting
    - Rate limiting
    """
    
    AUTH_TYPES = ["bearer", "cookie", "header", "basic", "api_key"]
    
    def __init__(self, base_url: str = ""):
        self.base_url = base_url.rstrip('/') if base_url else ""
        self.session = requests.Session()
        
        # Multi-auth: store multiple tokens
        self.auth_tokens: Dict[str, AuthToken] = {}
        
        # Legacy single-auth (for backward compatibility)
        self.auth_type: str = "none"
        self.auth_value: str = ""
        
        # Custom headers (applied to all requests)
        self.custom_headers: Dict[str, str] = {}
        
        # Scope
        self.scope_patterns: List[str] = []
        self.exclude_patterns: List[str] = []
        
        # Rate limiting
        self.rate_limit: float = 0
        self._last_request_time: float = 0
        
        # Logging
        self.request_log: List[RequestLog] = []
        self.log_requests: bool = True
        self.max_log_entries: int = 1000
        
        # Fingerprint cache
        self._fingerprint: Optional[FingerprintResult] = None
        
        # Timeouts and SSL
        self.timeout: int = 30
        self.verify_ssl: bool = True
        
        # Burp integration
        self.burp = BurpIntegration()
    
    # ========================================================================
    # Multi-Auth Management
    # ========================================================================
    
    def add_auth(
        self,
        name: str,
        value: str,
        auth_type: str = "header",
        header: str = None,
        cookie_name: str = None,
        description: str = ""
    ) -> "Target":
        """
        Add an authentication token.
        
        Args:
            name: Identifier for this auth (e.g., "jwt", "csrf", "session")
            value: The token/credential value
            auth_type: Type of auth - bearer, cookie, header, basic, api_key
            header: Header name (for bearer/header/api_key types)
            cookie_name: Cookie name (for cookie type)
            description: Human-readable description
            
        Returns:
            self for chaining
            
        Examples:
            target.add_auth("jwt", "eyJ...", auth_type="bearer")
            target.add_auth("csrf", "abc123", header="X-CSRF-Token")
            target.add_auth("session", "xyz", auth_type="cookie", cookie_name="session_id")
            target.add_auth("tenant", "org-123", header="X-Tenant-ID")
            target.add_auth("basic", "user:pass", auth_type="basic")
        """
        # Determine header name based on type
        if auth_type == "bearer":
            header = header or "Authorization"
            value_to_store = value
        elif auth_type == "api_key":
            header = header or "X-API-Key"
            value_to_store = value
        elif auth_type == "basic":
            header = "Authorization"
            if ":" in value:
                user, pwd = value.split(":", 1)
                encoded = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                value_to_store = encoded
            else:
                value_to_store = value
        else:
            value_to_store = value
        
        token = AuthToken(
            name=name,
            auth_type=auth_type,
            value=value_to_store,
            header_name=header or "",
            cookie_name=cookie_name or name,
            description=description,
        )
        
        self.auth_tokens[name] = token
        self._apply_auth_token(token)
        
        # Update legacy fields for backward compatibility
        if not self.auth_type or self.auth_type == "none":
            self.auth_type = auth_type
            self.auth_value = value
        
        return self
    
    def _apply_auth_token(self, token: AuthToken):
        """Apply an auth token to the session."""
        if token.auth_type == "bearer":
            self.session.headers[token.header_name] = f"Bearer {token.value}"
        elif token.auth_type == "basic":
            self.session.headers["Authorization"] = f"Basic {token.value}"
        elif token.auth_type == "api_key":
            self.session.headers[token.header_name] = token.value
        elif token.auth_type == "header":
            self.session.headers[token.header_name] = token.value
        elif token.auth_type == "cookie":
            self.session.cookies.set(token.cookie_name, token.value)
    
    def remove_auth(self, name: str) -> "Target":
        """Remove an auth token by name."""
        if name in self.auth_tokens:
            token = self.auth_tokens.pop(name)
            
            # Remove from session
            if token.auth_type in ["bearer", "basic", "api_key", "header"]:
                self.session.headers.pop(token.header_name, None)
            elif token.auth_type == "cookie":
                self.session.cookies.pop(token.cookie_name, None)
        
        return self
    
    def clear_auth(self) -> "Target":
        """Clear all authentication."""
        self.auth_tokens.clear()
        self.auth_type = "none"
        self.auth_value = ""
        
        # Clear session auth
        self.session.headers.pop("Authorization", None)
        self.session.auth = None
        self.session.cookies.clear()
        
        # Re-apply custom headers
        for k, v in self.custom_headers.items():
            self.session.headers[k] = v
        
        return self
    
    def list_auth(self) -> List[Dict[str, Any]]:
        """List all configured auth tokens."""
        return [
            {
                "name": token.name,
                "type": token.auth_type,
                "header": token.header_name or token.cookie_name,
                "value_preview": token.value[:20] + "..." if len(token.value) > 20 else token.value,
                "description": token.description,
            }
            for token in self.auth_tokens.values()
        ]
    
    def get_auth(self, name: str) -> Optional[AuthToken]:
        """Get an auth token by name."""
        return self.auth_tokens.get(name)
    
    # ========================================================================
    # Legacy Single-Auth Methods (backward compatibility)
    # ========================================================================
    
    def set_auth_bearer(self, token: str):
        """Set Bearer token authentication."""
        self.add_auth("bearer", token, auth_type="bearer")
    
    def set_auth_session(self, cookie_value: str, cookie_name: str = "session"):
        """Set session cookie authentication."""
        self.add_auth("session", cookie_value, auth_type="cookie", cookie_name=cookie_name)
    
    def set_auth_basic(self, username: str, password: str):
        """Set HTTP Basic authentication."""
        self.add_auth("basic", f"{username}:{password}", auth_type="basic")
    
    def set_auth_header(self, header_name: str, header_value: str):
        """Set custom header authentication."""
        self.add_auth(header_name.lower().replace("-", "_"), header_value, 
                     auth_type="header", header=header_name)
    
    def set_auth_api_key(self, api_key: str, header_name: str = "X-API-Key"):
        """Set API key authentication."""
        self.add_auth("api_key", api_key, auth_type="api_key", header=header_name)
    
    # ========================================================================
    # Headers Management
    # ========================================================================
    
    def add_header(self, name: str, value: str) -> "Target":
        """Add a custom header to all requests."""
        self.custom_headers[name] = value
        self.session.headers[name] = value
        return self
    
    def remove_header(self, name: str) -> "Target":
        """Remove a custom header."""
        self.custom_headers.pop(name, None)
        self.session.headers.pop(name, None)
        return self
    
    def set_headers(self, headers: Dict[str, str]) -> "Target":
        """Set multiple headers at once."""
        for name, value in headers.items():
            self.add_header(name, value)
        return self
    
    # ========================================================================
    # Burp Integration
    # ========================================================================
    
    def enable_burp_proxy(self, proxy_url: str = "http://127.0.0.1:8080") -> "Target":
        """Enable routing requests through Burp proxy."""
        self.burp.configure(proxy_url=proxy_url)
        return self
    
    def disable_burp_proxy(self) -> "Target":
        """Disable Burp proxy routing."""
        self.burp.enabled = False
        return self
    
    def import_from_burp_request(self, raw_request: str, host: str = None) -> "Target":
        """
        Import auth and headers from a raw Burp request.
        
        Args:
            raw_request: Raw HTTP request string from Burp
            host: Override host/base URL
            
        Returns:
            self for chaining
        """
        parsed = self.burp.parse_burp_request(raw_request)
        
        if not parsed:
            return self
        
        # Set URL from Host header if provided
        if host:
            self.base_url = host.rstrip('/')
        elif "Host" in parsed.get("headers", {}):
            host_header = parsed["headers"]["Host"]
            # Determine protocol (default to https)
            protocol = "https" if "443" in host_header else "http"
            self.base_url = f"{protocol}://{host_header}"
        
        # Import headers (skip some standard ones)
        skip_headers = {"host", "content-length", "connection", "accept-encoding"}
        
        for header, value in parsed.get("headers", {}).items():
            header_lower = header.lower()
            
            if header_lower in skip_headers:
                continue
            
            # Handle Authorization header specially
            if header_lower == "authorization":
                if value.lower().startswith("bearer "):
                    token = value[7:]
                    self.add_auth("bearer", token, auth_type="bearer")
                elif value.lower().startswith("basic "):
                    token = value[6:]
                    self.add_auth("basic", token, auth_type="basic")
                else:
                    self.add_auth("authorization", value, auth_type="header", header="Authorization")
            
            # Handle CSRF tokens
            elif "csrf" in header_lower or "xsrf" in header_lower:
                self.add_auth("csrf", value, auth_type="header", header=header)
            
            # Other custom headers
            else:
                self.add_header(header, value)
        
        # Import cookies
        for cookie_name, cookie_value in parsed.get("cookies", {}).items():
            # Common session cookie names
            if any(s in cookie_name.lower() for s in ["session", "auth", "token", "jwt", "sid"]):
                self.add_auth(f"cookie_{cookie_name}", cookie_value, 
                             auth_type="cookie", cookie_name=cookie_name)
            else:
                self.session.cookies.set(cookie_name, cookie_value)
        
        return self
    
    async def import_from_burp_history(self, host_filter: str = None) -> "Target":
        """
        Import auth from Burp proxy history via MCP.
        
        Gets the most recent request matching the filter and imports its auth.
        """
        history = await self.burp.get_proxy_history(host_filter)
        
        if history:
            # Use the most recent request
            latest = history[-1]
            if "request" in latest:
                self.import_from_burp_request(latest["request"], host_filter)
        
        return self
    
    # ========================================================================
    # Scope Management
    # ========================================================================
    
    def add_scope(self, pattern: str) -> "Target":
        """Add a URL pattern to scope."""
        if pattern not in self.scope_patterns:
            self.scope_patterns.append(pattern)
        return self
    
    def remove_scope(self, pattern: str) -> "Target":
        """Remove a pattern from scope."""
        if pattern in self.scope_patterns:
            self.scope_patterns.remove(pattern)
        return self
    
    def add_exclude(self, pattern: str) -> "Target":
        """Add a pattern to exclude from testing."""
        if pattern not in self.exclude_patterns:
            self.exclude_patterns.append(pattern)
        return self
    
    def is_in_scope(self, url: str) -> bool:
        """Check if a URL is in scope."""
        parsed = urlparse(url)
        path = parsed.path or "/"
        
        for pattern in self.exclude_patterns:
            if fnmatch(path, pattern) or fnmatch(url, pattern):
                return False
        
        if not self.scope_patterns:
            return True
        
        for pattern in self.scope_patterns:
            if fnmatch(path, pattern) or fnmatch(url, pattern):
                return True
        
        return False
    
    def clear_scope(self) -> "Target":
        """Clear all scope patterns."""
        self.scope_patterns.clear()
        self.exclude_patterns.clear()
        return self
    
    # ========================================================================
    # HTTP Client
    # ========================================================================
    
    def request(
        self,
        method: str,
        path: str,
        check_scope: bool = True,
        **kwargs
    ) -> Optional[requests.Response]:
        """
        Make an HTTP request to the target.
        
        Args:
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            path: URL path (will be joined with base_url)
            check_scope: Whether to check if URL is in scope
            **kwargs: Additional arguments for requests
            
        Returns:
            Response object or None on error
        """
        if not self.base_url:
            raise ValueError("Target URL not set. Use set_url() or add base_url in constructor.")
        
        # Build full URL
        if path.startswith("http"):
            url = path
        else:
            url = urljoin(self.base_url + "/", path.lstrip('/'))
        
        # Check scope
        if check_scope and not self.is_in_scope(url):
            raise ValueError(f"URL out of scope: {url}")
        
        # Rate limiting
        if self.rate_limit > 0:
            elapsed = time.time() - self._last_request_time
            wait_time = (1.0 / self.rate_limit) - elapsed
            if wait_time > 0:
                time.sleep(wait_time)
        
        # Merge custom headers
        headers = kwargs.pop("headers", {})
        headers = {**self.custom_headers, **headers}
        
        # Configure proxy if Burp is enabled
        proxies = self.burp.get_proxy_config() if self.burp.enabled else {}
        
        # Make request
        start_time = time.time()
        error = None
        response = None
        
        try:
            response = self.session.request(
                method,
                url,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_ssl if not self.burp.enabled else False,
                proxies=proxies,
                **kwargs
            )
            self._last_request_time = time.time()
            
        except requests.RequestException as e:
            error = str(e)
        
        response_time = time.time() - start_time
        
        # Log request
        if self.log_requests:
            self._log_request(
                method=method,
                url=url,
                response=response,
                response_time=response_time,
                request_headers=headers,
                request_body=kwargs.get("data") or kwargs.get("json"),
                error=error
            )
        
        return response
    
    def get(self, path: str, **kwargs) -> Optional[requests.Response]:
        """Shortcut for GET request."""
        return self.request("GET", path, **kwargs)
    
    def post(self, path: str, **kwargs) -> Optional[requests.Response]:
        """Shortcut for POST request."""
        return self.request("POST", path, **kwargs)
    
    def put(self, path: str, **kwargs) -> Optional[requests.Response]:
        """Shortcut for PUT request."""
        return self.request("PUT", path, **kwargs)
    
    def delete(self, path: str, **kwargs) -> Optional[requests.Response]:
        """Shortcut for DELETE request."""
        return self.request("DELETE", path, **kwargs)
    
    def _log_request(
        self,
        method: str,
        url: str,
        response: Optional[requests.Response],
        response_time: float,
        request_headers: Dict[str, str],
        request_body: Any,
        error: Optional[str]
    ):
        """Log a request/response pair."""
        if len(self.request_log) >= self.max_log_entries:
            self.request_log.pop(0)
        
        body_str = None
        if request_body:
            if isinstance(request_body, dict):
                body_str = json.dumps(request_body)
            else:
                body_str = str(request_body)
        
        log_entry = RequestLog(
            timestamp=datetime.now(),
            method=method,
            url=url,
            status_code=response.status_code if response else 0,
            response_time=response_time,
            request_headers=request_headers,
            request_body=body_str,
            response_headers=dict(response.headers) if response else {},
            response_body=response.text[:5000] if response else "",
            error=error
        )
        
        self.request_log.append(log_entry)
    
    # ========================================================================
    # Fingerprinting
    # ========================================================================
    
    def fingerprint(self, force: bool = False) -> FingerprintResult:
        """Fingerprint the target to detect technologies."""
        if self._fingerprint and not force:
            return self._fingerprint
        
        result = FingerprintResult()
        
        if not self.base_url:
            return result
        
        try:
            response = self.get("/", check_scope=False)
            if not response:
                return result
        except Exception:
            return result
        
        headers = response.headers
        result.headers = dict(headers)
        result.server = headers.get("Server", "")
        
        # X-Powered-By
        powered_by = headers.get("X-Powered-By", "").lower()
        if "php" in powered_by:
            result.technologies.append("php")
        if "asp.net" in powered_by:
            result.technologies.append("asp.net")
        if "express" in powered_by:
            result.technologies.extend(["express", "nodejs"])
        
        # Security headers
        result.security_headers = {
            "X-Frame-Options": "X-Frame-Options" in headers,
            "X-Content-Type-Options": "X-Content-Type-Options" in headers,
            "X-XSS-Protection": "X-XSS-Protection" in headers,
            "Content-Security-Policy": "Content-Security-Policy" in headers,
            "Strict-Transport-Security": "Strict-Transport-Security" in headers,
        }
        
        # Cookies
        result.cookies = [c.name for c in response.cookies]
        
        # Cookie-based tech detection
        for cookie in response.cookies:
            name = cookie.name.lower()
            if "jsessionid" in name:
                result.technologies.append("java")
            if "phpsessid" in name:
                result.technologies.append("php")
            if "laravel" in name:
                result.frameworks.append("laravel")
                result.technologies.append("php")
            if "django" in name:
                result.frameworks.append("django")
                result.technologies.append("python")
        
        # Response body analysis
        body = response.text.lower()
        
        if "react" in body or "_react" in body:
            result.technologies.append("react")
        if "angular" in body or "ng-" in body:
            result.technologies.append("angular")
        if "vue" in body or "__vue__" in body:
            result.technologies.append("vue")
        if "jwt" in body or "eyj" in body:
            result.technologies.append("jwt")
        if "graphql" in body:
            result.technologies.append("graphql")
        
        # Probe endpoints
        probe_endpoints = ["/api", "/api/v1", "/graphql", "/swagger", "/api-docs", "/openapi.json"]
        
        for endpoint in probe_endpoints:
            try:
                probe_resp = self.get(endpoint, check_scope=False)
                if probe_resp and probe_resp.status_code < 400:
                    result.endpoints_found.append(endpoint)
                    if endpoint == "/graphql":
                        result.technologies.append("graphql")
                    if endpoint in ["/swagger", "/api-docs", "/openapi.json"]:
                        result.technologies.append("openapi")
            except Exception:
                pass
        
        result.technologies = list(set(result.technologies))
        result.frameworks = list(set(result.frameworks))
        
        self._fingerprint = result
        return result
    
    # ========================================================================
    # Serialization
    # ========================================================================
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize target configuration."""
        return {
            "base_url": self.base_url,
            "auth_tokens": {name: token.to_dict() for name, token in self.auth_tokens.items()},
            "custom_headers": self.custom_headers,
            "scope_patterns": self.scope_patterns,
            "exclude_patterns": self.exclude_patterns,
            "rate_limit": self.rate_limit,
            "timeout": self.timeout,
            "verify_ssl": self.verify_ssl,
            "burp_enabled": self.burp.enabled,
            "burp_proxy_url": self.burp.proxy_url,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Target":
        """Deserialize target configuration."""
        target = cls(data.get("base_url", ""))
        
        # Restore auth tokens
        for name, token_data in data.get("auth_tokens", {}).items():
            token = AuthToken.from_dict(token_data)
            target.auth_tokens[name] = token
            target._apply_auth_token(token)
        
        # Restore other settings
        target.custom_headers = data.get("custom_headers", {})
        for k, v in target.custom_headers.items():
            target.session.headers[k] = v
        
        target.scope_patterns = data.get("scope_patterns", [])
        target.exclude_patterns = data.get("exclude_patterns", [])
        target.rate_limit = data.get("rate_limit", 0)
        target.timeout = data.get("timeout", 30)
        target.verify_ssl = data.get("verify_ssl", True)
        
        if data.get("burp_enabled"):
            target.burp.configure(proxy_url=data.get("burp_proxy_url"))
        
        return target
    
    def save(self, path: Path):
        """Save target configuration to file."""
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    @classmethod
    def load(cls, path: Path) -> "Target":
        """Load target configuration from file."""
        with open(path) as f:
            return cls.from_dict(json.load(f))
    
    # ========================================================================
    # URL Management
    # ========================================================================
    
    def set_url(self, url: str) -> "Target":
        """Set the target base URL."""
        self.base_url = url.rstrip('/')
        self._fingerprint = None
        return self
    
    # ========================================================================
    # Status and Display
    # ========================================================================
    
    def get_status(self) -> Dict[str, Any]:
        """Get target status summary."""
        return {
            "url": self.base_url,
            "auth_tokens": len(self.auth_tokens),
            "auth_types": list(set(t.auth_type for t in self.auth_tokens.values())),
            "custom_headers": len(self.custom_headers),
            "scope_patterns": len(self.scope_patterns),
            "requests_made": len(self.request_log),
            "fingerprinted": self._fingerprint is not None,
            "burp_enabled": self.burp.enabled,
        }
    
    def __str__(self) -> str:
        """String representation."""
        auth_count = len(self.auth_tokens)
        auth_str = f"({auth_count} auth tokens)" if auth_count else "(no auth)"
        burp_str = " [Burp]" if self.burp.enabled else ""
        return f"Target: {self.base_url} {auth_str}{burp_str}"


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Target CLI with Multi-Auth")
    parser.add_argument("url", help="Target URL")
    parser.add_argument("--bearer", help="Bearer token")
    parser.add_argument("--csrf", help="CSRF token")
    parser.add_argument("--session", help="Session cookie (name=value)")
    parser.add_argument("--header", action="append", help="Custom header (Name:Value)")
    parser.add_argument("--burp", action="store_true", help="Enable Burp proxy")
    parser.add_argument("--fingerprint", "-f", action="store_true", help="Fingerprint target")
    parser.add_argument("--list-auth", action="store_true", help="List configured auth")
    
    args = parser.parse_args()
    
    target = Target(args.url)
    
    if args.bearer:
        target.add_auth("jwt", args.bearer, auth_type="bearer")
        print("Auth: Bearer token added")
    
    if args.csrf:
        target.add_auth("csrf", args.csrf, auth_type="header", header="X-CSRF-Token")
        print("Auth: CSRF token added")
    
    if args.session:
        if "=" in args.session:
            name, value = args.session.split("=", 1)
            target.add_auth("session", value, auth_type="cookie", cookie_name=name)
        else:
            target.add_auth("session", args.session, auth_type="cookie")
        print("Auth: Session cookie added")
    
    if args.header:
        for h in args.header:
            if ":" in h:
                name, value = h.split(":", 1)
                target.add_header(name.strip(), value.strip())
                print(f"Header: {name.strip()} added")
    
    if args.burp:
        target.enable_burp_proxy()
        print("Burp proxy enabled")
    
    print(target)
    
    if args.list_auth:
        print("\nConfigured Auth:")
        for auth in target.list_auth():
            print(f"  {auth['name']}: {auth['type']} -> {auth['header']}")
    
    if args.fingerprint:
        print("\nFingerprinting target...")
        fp = target.fingerprint()
        print(f"  Server: {fp.server}")
        print(f"  Technologies: {', '.join(fp.technologies) or 'unknown'}")
        print(f"  Frameworks: {', '.join(fp.frameworks) or 'unknown'}")
