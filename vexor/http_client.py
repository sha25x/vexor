"""
Shared HTTP client using requests.

ponytail: replaces 4x copy-pasted urllib boilerplate in tools.py
and 2x in agents.py with one shared module.
"""

import json
import re
import urllib.parse
import requests
from typing import Optional, Dict, Any, List


# Suppress InsecureRequestWarning for pentest use (self-signed certs)
requests.packages.urllib3.disable_warnings(
    requests.packages.urllib3.exceptions.InsecureRequestWarning
)

_DEFAULT_TIMEOUT = 30
_DEFAULT_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"


def make_request(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    follow_redirects: bool = True,
    timeout: int = _DEFAULT_TIMEOUT,
    max_body: int = 20000,
) -> Dict[str, Any]:
    """
    Make an HTTP request. Returns a dict with status, headers, body, url.
    Never raises -- errors are returned in the dict.
    """
    try:
        resp = requests.request(
            method=method.upper(),
            url=url,
            headers=headers or {},
            data=body.encode() if body else None,
            verify=False,
            allow_redirects=follow_redirects,
            timeout=timeout,
        )
        resp_body = resp.text
        if max_body and len(resp_body) > max_body:
            resp_body = resp_body[:max_body] + "\n... (truncated)"

        return {
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp_body,
            "url": str(resp.url),
        }
    except Exception as e:
        return {"status": 0, "error": str(e), "url": url}


def fetch_url(url: str, timeout: int = _DEFAULT_TIMEOUT, max_body: int = 100000) -> Dict[str, Any]:
    """GET a URL and return content, optionally converting HTML to text."""
    if not url.startswith(("http://", "https://")):
        return {"error": "URL must start with http:// or https://"}
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": _DEFAULT_UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
            verify=False,
            timeout=timeout,
        )
        content = resp.text
        content_type = resp.headers.get("content-type", "")

        if len(content) > max_body:
            content = content[:max_body] + "\n... (truncated)"
        if "text/html" in content_type:
            content = html_to_text(content)

        return {"content": content, "url": str(resp.url), "content_type": content_type, "status": resp.status_code}
    except Exception as e:
        return {"error": str(e), "url": url}


def search_duckduckgo(query: str, num_results: int = 5) -> List[Dict[str, str]]:
    """Search DuckDuckGo HTML. Returns list of {title, url, snippet}."""
    try:
        resp = requests.get(
            f"https://html.duckduckgo.com/html/?q={urllib.parse.quote_plus(query)}",
            headers={"User-Agent": _DEFAULT_UA, "Accept-Language": "en-US,en;q=0.5"},
            timeout=15,
        )
        html = resp.text
        results = []
        pattern = re.compile(
            r'<a[^>]*class="result__a"[^>]*href="([^"]*)"[^>]*>([^<]*)</a>.*?'
            r'<a[^>]*class="result__snippet"[^>]*>([^<]*)</a>',
            re.DOTALL | re.IGNORECASE,
        )
        for href, title, snippet in pattern.findall(html)[:num_results]:
            actual_url = href
            if href.startswith("//duckduckgo.com/l/?uddg="):
                actual_url = urllib.parse.unquote(href.split("uddg=")[1].split("&")[0])
            elif href.startswith("//"):
                actual_url = "https:" + href
            if actual_url and title.strip():
                results.append({"title": title.strip(), "url": actual_url, "snippet": snippet.strip()})
        return results
    except Exception:
        return []


def html_to_text(html_content: str) -> str:
    """Convert HTML to readable text using stdlib HTMLParser."""
    from html.parser import HTMLParser
    from html import unescape

    class _Parser(HTMLParser):
        def __init__(self):
            super().__init__()
            self._parts: list = []
            self._skip = False

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self._skip = True
            elif tag in ("br", "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr"):
                self._parts.append("\n")

        def handle_endtag(self, tag):
            if tag in ("script", "style"):
                self._skip = False

        def handle_data(self, data):
            if not self._skip:
                self._parts.append(data)

    parser = _Parser()
    parser.feed(unescape(html_content))
    text = "".join(parser._parts)
    # Collapse runs of whitespace
    text = re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()
