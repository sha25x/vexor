#!/usr/bin/env python3
"""
Browser Automation Module - Native Playwright for DPoP/SSO Testing

Provides browser automation capabilities for testing DPoP-protected APIs and SSO flows
that can't be captured via traditional proxy tools.

Key Features:
- Persistent browser context (survives across tool calls)
- DPoP signing oracle (use browser's crypto to sign proofs without extracting keys)
- Cookie/localStorage/sessionStorage access
- Network request interception
- SSO flow automation

The DPoP Attack Vector:
DPoP keys are typically non-exportable (extractable: false), but we can still USE them
to sign arbitrary proofs via the Oracle Attack. We call crypto.subtle.sign() with the
existing key handle - the browser's crypto subsystem becomes our signing oracle.

Usage:
    from browser import BrowserManager
    
    browser = BrowserManager()
    await browser.launch()
    await browser.navigate("https://target.com/login")
    # User authenticates manually, DPoP key pair is created
    
    # Now sign arbitrary DPoP proofs using the browser's key
    proof = await browser.sign_dpop_proof("POST", "https://target.com/api/users")
    
    # Use proof in http_request tool
    response = http_request(url="https://target.com/api/users", headers={"DPoP": proof})
"""

import asyncio
import json
import base64
import hashlib
import time
import os
from pathlib import Path
from typing import Optional, Dict, Any, List, Callable
from dataclasses import dataclass, field
from datetime import datetime

# Playwright is optional - only loaded when browser tools are used
_playwright = None
_playwright_async = None


def _ensure_playwright():
    """Lazy-load playwright to avoid startup cost."""
    global _playwright, _playwright_async
    if _playwright_async is None:
        try:
            from playwright.async_api import async_playwright
            _playwright_async = async_playwright
        except ImportError:
            raise ImportError(
                "Playwright not installed. Run: pip install playwright && playwright install chromium"
            )
    return _playwright_async


@dataclass
class BrowserState:
    """Tracks browser state across tool calls."""
    launched: bool = False
    current_url: Optional[str] = None
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    local_storage: Dict[str, str] = field(default_factory=dict)
    session_storage: Dict[str, str] = field(default_factory=dict)
    dpop_key_location: Optional[str] = None  # Where the DPoP key is stored (indexeddb, memory, etc.)
    dpop_key_handle: Optional[str] = None  # Reference to the key (for IndexedDB: db name + store + key)
    intercepted_requests: List[Dict[str, Any]] = field(default_factory=list)
    last_error: Optional[str] = None


class BrowserManager:
    """
    Manages a persistent Playwright browser instance for security testing.
    
    The browser stays alive across multiple tool calls, maintaining:
    - Authentication state (cookies, tokens)
    - DPoP key pairs (in browser's crypto subsystem)
    - localStorage/sessionStorage data
    """
    
    def __init__(self, headless: bool = False, user_data_dir: Optional[str] = None):
        """
        Initialize browser manager.
        
        Args:
            headless: Run browser without UI (default: False for manual auth)
            user_data_dir: Persistent browser profile directory
        """
        self.headless = headless
        self.user_data_dir = user_data_dir or str(
            Path.home() / ".vexor" / "browser_profile"
        )
        
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self.state = BrowserState()
        
        # Request interception callback
        self._on_request: Optional[Callable] = None
        self._on_response: Optional[Callable] = None
    
    async def launch(self, proxy: Optional[str] = None) -> Dict[str, Any]:
        """
        Launch browser with persistent context.
        
        Args:
            proxy: Optional proxy URL (e.g., "http://127.0.0.1:8080" for Burp)
        
        Returns:
            Status dict with browser info
        """
        if self._browser:
            return {"status": "already_launched", "url": self.state.current_url}
        
        try:
            _ensure_playwright()
            self._playwright = await _playwright_async().__aenter__()
            
            # Ensure user data dir exists
            Path(self.user_data_dir).mkdir(parents=True, exist_ok=True)
            
            # Launch options
            launch_opts = {
                "headless": self.headless,
                "args": [
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                ]
            }
            
            # Context options
            context_opts = {
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "viewport": {"width": 1280, "height": 800},
                "ignore_https_errors": True,  # For testing with self-signed certs
            }
            
            if proxy:
                context_opts["proxy"] = {"server": proxy}
            
            # Use persistent context for state preservation
            self._context = await self._playwright.chromium.launch_persistent_context(
                self.user_data_dir,
                **launch_opts,
                **context_opts
            )
            
            # Get or create page
            if self._context.pages:
                self._page = self._context.pages[0]
            else:
                self._page = await self._context.new_page()
            
            # Set up request interception
            await self._setup_interception()
            
            self.state.launched = True
            self.state.last_error = None
            
            return {
                "status": "launched",
                "headless": self.headless,
                "user_data_dir": self.user_data_dir,
                "proxy": proxy
            }
            
        except Exception as e:
            self.state.last_error = str(e)
            return {"status": "error", "error": str(e)}
    
    async def _setup_interception(self):
        """Set up request/response interception for traffic capture."""
        if not self._page:
            return
        
        async def on_request(request):
            """Capture outgoing requests."""
            # Safely get post_data (may fail on binary data)
            try:
                post_data = request.post_data
            except:
                post_data = "(binary data)"
            
            entry = {
                "url": request.url,
                "method": request.method,
                "headers": dict(request.headers),
                "post_data": post_data,
                "timestamp": datetime.now().isoformat()
            }
            self.state.intercepted_requests.append(entry)
            
            # Keep only last 100 requests
            if len(self.state.intercepted_requests) > 100:
                self.state.intercepted_requests = self.state.intercepted_requests[-100:]
            
            if self._on_request:
                await self._on_request(entry)
        
        async def on_response(response):
            """Capture responses."""
            if self._on_response:
                try:
                    body = await response.text()
                except:
                    body = None
                await self._on_response({
                    "url": response.url,
                    "status": response.status,
                    "headers": dict(response.headers),
                    "body": body[:10000] if body else None
                })
        
        self._page.on("request", on_request)
        self._page.on("response", on_response)
    
    async def navigate(self, url: str, wait_for: str = "networkidle") -> Dict[str, Any]:
        """
        Navigate to a URL.
        
        Args:
            url: URL to navigate to
            wait_for: Wait condition - "load", "domcontentloaded", "networkidle"
        
        Returns:
            Page info including title, URL, cookies
        """
        if not self._page:
            return {"error": "Browser not launched. Call launch() first."}
        
        try:
            response = await self._page.goto(url, wait_until=wait_for, timeout=60000)
            self.state.current_url = self._page.url
            
            # Capture cookies
            self.state.cookies = await self._context.cookies()
            
            return {
                "status": "navigated",
                "url": self._page.url,
                "title": await self._page.title(),
                "response_status": response.status if response else None,
                "cookies_count": len(self.state.cookies)
            }
            
        except Exception as e:
            self.state.last_error = str(e)
            return {"error": str(e)}
    
    async def wait_for_auth(self, 
                           indicator_selector: Optional[str] = None,
                           indicator_url_pattern: Optional[str] = None,
                           timeout: int = 300) -> Dict[str, Any]:
        """
        Wait for user to complete authentication.
        
        The browser is visible (non-headless by default) so the user can:
        1. Enter credentials
        2. Complete MFA
        3. Handle SSO redirects
        
        Args:
            indicator_selector: CSS selector that appears after auth (e.g., ".dashboard")
            indicator_url_pattern: URL pattern that indicates auth complete (e.g., "/dashboard")
            timeout: Max seconds to wait (default: 5 minutes)
        
        Returns:
            Auth state including cookies, tokens found
        """
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            start = time.time()
            
            while time.time() - start < timeout:
                current_url = self._page.url
                
                # Check URL pattern
                if indicator_url_pattern and indicator_url_pattern in current_url:
                    break
                
                # Check selector
                if indicator_selector:
                    try:
                        elem = await self._page.wait_for_selector(
                            indicator_selector, timeout=2000
                        )
                        if elem:
                            break
                    except:
                        pass
                
                await asyncio.sleep(1)
            
            # Capture final state
            self.state.cookies = await self._context.cookies()
            self.state.current_url = self._page.url
            
            # Extract localStorage and sessionStorage
            storage = await self._page.evaluate("""() => {
                return {
                    localStorage: Object.fromEntries(
                        Object.keys(localStorage).map(k => [k, localStorage.getItem(k)])
                    ),
                    sessionStorage: Object.fromEntries(
                        Object.keys(sessionStorage).map(k => [k, sessionStorage.getItem(k)])
                    )
                };
            }""")
            
            self.state.local_storage = storage.get("localStorage", {})
            self.state.session_storage = storage.get("sessionStorage", {})
            
            # Look for auth tokens
            tokens_found = []
            for key, value in {**self.state.local_storage, **self.state.session_storage}.items():
                key_lower = key.lower()
                if any(t in key_lower for t in ["token", "auth", "jwt", "access", "bearer", "dpop"]):
                    tokens_found.append({
                        "key": key,
                        "storage": "localStorage" if key in self.state.local_storage else "sessionStorage",
                        "value_preview": value[:50] + "..." if len(value) > 50 else value
                    })
            
            # Look for auth cookies
            auth_cookies = []
            for cookie in self.state.cookies:
                name_lower = cookie.get("name", "").lower()
                if any(t in name_lower for t in ["token", "auth", "session", "jwt", "access"]):
                    auth_cookies.append({
                        "name": cookie["name"],
                        "domain": cookie.get("domain"),
                        "httpOnly": cookie.get("httpOnly", False),
                        "secure": cookie.get("secure", False)
                    })
            
            return {
                "status": "auth_complete",
                "url": self.state.current_url,
                "cookies_count": len(self.state.cookies),
                "tokens_found": tokens_found,
                "auth_cookies": auth_cookies,
                "local_storage_keys": list(self.state.local_storage.keys()),
                "session_storage_keys": list(self.state.session_storage.keys())
            }
            
        except Exception as e:
            self.state.last_error = str(e)
            return {"error": str(e)}
    
    async def find_dpop_key(self) -> Dict[str, Any]:
        """
        Search for DPoP key in browser storage.
        
        Checks:
        1. IndexedDB (most common for non-extractable keys)
        2. localStorage (if extractable)
        3. sessionStorage
        
        Returns info about where the key is stored.
        """
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            result = await self._page.evaluate("""async () => {
                const findings = {
                    indexedDB: [],
                    localStorage: [],
                    sessionStorage: [],
                    memory: false
                };
                
                // Check localStorage for DPoP-related keys
                for (let i = 0; i < localStorage.length; i++) {
                    const key = localStorage.key(i);
                    if (key && (key.toLowerCase().includes('dpop') || 
                               key.toLowerCase().includes('proof') ||
                               key.toLowerCase().includes('jwk'))) {
                        findings.localStorage.push({
                            key: key,
                            value: localStorage.getItem(key).substring(0, 200)
                        });
                    }
                }
                
                // Check sessionStorage
                for (let i = 0; i < sessionStorage.length; i++) {
                    const key = sessionStorage.key(i);
                    if (key && (key.toLowerCase().includes('dpop') || 
                               key.toLowerCase().includes('proof') ||
                               key.toLowerCase().includes('jwk'))) {
                        findings.sessionStorage.push({
                            key: key,
                            value: sessionStorage.getItem(key).substring(0, 200)
                        });
                    }
                }
                
                // Check IndexedDB for CryptoKey objects
                const databases = await indexedDB.databases();
                for (const dbInfo of databases) {
                    try {
                        const db = await new Promise((resolve, reject) => {
                            const request = indexedDB.open(dbInfo.name);
                            request.onsuccess = () => resolve(request.result);
                            request.onerror = () => reject(request.error);
                        });
                        
                        const storeNames = Array.from(db.objectStoreNames);
                        for (const storeName of storeNames) {
                            // Look for stores that might contain keys
                            if (storeName.toLowerCase().includes('key') ||
                                storeName.toLowerCase().includes('dpop') ||
                                storeName.toLowerCase().includes('crypto') ||
                                storeName.toLowerCase().includes('auth')) {
                                
                                try {
                                    const tx = db.transaction(storeName, 'readonly');
                                    const store = tx.objectStore(storeName);
                                    const keys = await new Promise((resolve, reject) => {
                                        const request = store.getAllKeys();
                                        request.onsuccess = () => resolve(request.result);
                                        request.onerror = () => reject(request.error);
                                    });
                                    
                                    if (keys.length > 0) {
                                        findings.indexedDB.push({
                                            database: dbInfo.name,
                                            store: storeName,
                                            keys: keys.slice(0, 10).map(k => String(k))
                                        });
                                    }
                                } catch (e) {
                                    // Store access failed, skip
                                }
                            }
                        }
                        db.close();
                    } catch (e) {
                        // Database access failed, skip
                    }
                }
                
                return findings;
            }""")
            
            # Determine most likely key location
            key_location = None
            key_handle = None
            
            if result.get("indexedDB"):
                for db in result["indexedDB"]:
                    if any(k.lower() in ["dpop", "private", "privatekey", "keypair"] 
                           for k in db.get("keys", [])):
                        key_location = "indexedDB"
                        key_handle = f"{db['database']}/{db['store']}"
                        break
            
            if not key_location and result.get("localStorage"):
                key_location = "localStorage"
                key_handle = result["localStorage"][0]["key"]
            
            if not key_location and result.get("sessionStorage"):
                key_location = "sessionStorage"
                key_handle = result["sessionStorage"][0]["key"]
            
            self.state.dpop_key_location = key_location
            self.state.dpop_key_handle = key_handle
            
            return {
                "status": "search_complete",
                "findings": result,
                "likely_location": key_location,
                "key_handle": key_handle,
                "recommendation": self._get_dpop_recommendation(result)
            }
            
        except Exception as e:
            self.state.last_error = str(e)
            return {"error": str(e)}
    
    def _get_dpop_recommendation(self, findings: Dict) -> str:
        """Get recommendation based on DPoP key findings."""
        if findings.get("indexedDB"):
            return (
                "DPoP key likely stored in IndexedDB as CryptoKey. "
                "Use sign_dpop_proof() to sign proofs via the Oracle Attack - "
                "we can call crypto.subtle.sign() without extracting the key."
            )
        elif findings.get("localStorage") or findings.get("sessionStorage"):
            return (
                "DPoP key found in web storage (likely extractable JWK). "
                "You may be able to extract the full key and sign proofs externally."
            )
        else:
            return (
                "No DPoP key found in storage. The key may be: "
                "(1) stored in memory only (dies on page reload), "
                "(2) using a different storage pattern, or "
                "(3) not yet created (complete auth flow first)."
            )
    
    async def sign_dpop_proof(self,
                              method: str,
                              url: str,
                              access_token: Optional[str] = None,
                              nonce: Optional[str] = None,
                              db_name: Optional[str] = None,
                              store_name: Optional[str] = None,
                              key_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Sign a DPoP proof using the browser's crypto subsystem (Oracle Attack).
        
        This is the key capability: we use the browser's own signing key
        without extracting it. The key can be non-extractable and we still
        sign arbitrary proofs.
        
        Args:
            method: HTTP method (GET, POST, etc.)
            url: Target URL for the proof
            access_token: Optional access token to bind (creates 'ath' claim)
            nonce: Optional server-provided nonce
            db_name: IndexedDB database name (auto-detected if not provided)
            store_name: IndexedDB object store name
            key_id: Key identifier in the store
        
        Returns:
            Signed DPoP proof JWT or error
        """
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            # Use provided or auto-detected key location
            if not db_name and self.state.dpop_key_handle:
                parts = self.state.dpop_key_handle.split("/")
                if len(parts) >= 2:
                    db_name = parts[0]
                    store_name = parts[1]
            
            result = await self._page.evaluate("""async (params) => {
                const { method, url, accessToken, nonce, dbName, storeName, keyId } = params;
                
                // Helper: Base64URL encode
                function base64UrlEncode(data) {
                    let str;
                    if (data instanceof ArrayBuffer) {
                        str = String.fromCharCode(...new Uint8Array(data));
                    } else if (typeof data === 'string') {
                        str = data;
                    } else {
                        str = JSON.stringify(data);
                    }
                    return btoa(str)
                        .replace(/\\+/g, '-')
                        .replace(/\\//g, '_')
                        .replace(/=+$/, '');
                }
                
                // Helper: SHA-256 hash
                async function sha256(data) {
                    const encoder = new TextEncoder();
                    const buffer = await crypto.subtle.digest('SHA-256', encoder.encode(data));
                    return base64UrlEncode(buffer);
                }
                
                // Helper: Generate UUID
                function generateUUID() {
                    return crypto.randomUUID ? crypto.randomUUID() : 
                           'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
                               const r = Math.random() * 16 | 0;
                               return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
                           });
                }
                
                try {
                    let privateKey = null;
                    let publicKeyJwk = null;
                    
                    // Strategy 1: Try IndexedDB
                    if (dbName && storeName) {
                        try {
                            const db = await new Promise((resolve, reject) => {
                                const request = indexedDB.open(dbName);
                                request.onsuccess = () => resolve(request.result);
                                request.onerror = () => reject(request.error);
                            });
                            
                            const tx = db.transaction(storeName, 'readonly');
                            const store = tx.objectStore(storeName);
                            
                            // Try common key patterns
                            const keyPatterns = keyId ? [keyId] : [
                                'dpop', 'dpop-key', 'dpop_key', 'privateKey', 'private',
                                'keypair', 'key-pair', 'signingKey', 'signing_key'
                            ];
                            
                            for (const pattern of keyPatterns) {
                                const result = await new Promise((resolve) => {
                                    const request = store.get(pattern);
                                    request.onsuccess = () => resolve(request.result);
                                    request.onerror = () => resolve(null);
                                });
                                
                                if (result) {
                                    // Could be a CryptoKey or a key pair object
                                    if (result instanceof CryptoKey) {
                                        privateKey = result;
                                    } else if (result.privateKey instanceof CryptoKey) {
                                        privateKey = result.privateKey;
                                        if (result.publicKey instanceof CryptoKey) {
                                            publicKeyJwk = await crypto.subtle.exportKey('jwk', result.publicKey);
                                        }
                                    } else if (result.private instanceof CryptoKey) {
                                        privateKey = result.private;
                                        if (result.public instanceof CryptoKey) {
                                            publicKeyJwk = await crypto.subtle.exportKey('jwk', result.public);
                                        }
                                    }
                                    if (privateKey) break;
                                }
                            }
                            
                            db.close();
                        } catch (e) {
                            console.log('IndexedDB access failed:', e);
                        }
                    }
                    
                    // Strategy 2: Search all IndexedDB databases
                    if (!privateKey) {
                        const databases = await indexedDB.databases();
                        for (const dbInfo of databases) {
                            try {
                                const db = await new Promise((resolve, reject) => {
                                    const request = indexedDB.open(dbInfo.name);
                                    request.onsuccess = () => resolve(request.result);
                                    request.onerror = () => reject(request.error);
                                });
                                
                                const storeNames = Array.from(db.objectStoreNames);
                                for (const sn of storeNames) {
                                    try {
                                        const tx = db.transaction(sn, 'readonly');
                                        const store = tx.objectStore(sn);
                                        const allKeys = await new Promise((resolve) => {
                                            const request = store.getAllKeys();
                                            request.onsuccess = () => resolve(request.result);
                                            request.onerror = () => resolve([]);
                                        });
                                        
                                        for (const k of allKeys) {
                                            const val = await new Promise((resolve) => {
                                                const request = store.get(k);
                                                request.onsuccess = () => resolve(request.result);
                                                request.onerror = () => resolve(null);
                                            });
                                            
                                            if (val instanceof CryptoKey && val.type === 'private') {
                                                privateKey = val;
                                                break;
                                            }
                                            if (val && val.privateKey instanceof CryptoKey) {
                                                privateKey = val.privateKey;
                                                if (val.publicKey instanceof CryptoKey) {
                                                    publicKeyJwk = await crypto.subtle.exportKey('jwk', val.publicKey);
                                                }
                                                break;
                                            }
                                        }
                                        if (privateKey) break;
                                    } catch (e) {}
                                }
                                db.close();
                                if (privateKey) break;
                            } catch (e) {}
                        }
                    }
                    
                    if (!privateKey) {
                        return { 
                            error: 'No DPoP private key found in browser storage',
                            suggestion: 'Complete authentication flow first to create the key pair'
                        };
                    }
                    
                    // Get algorithm from key
                    const algorithm = privateKey.algorithm;
                    let alg;
                    if (algorithm.name === 'ECDSA') {
                        alg = algorithm.namedCurve === 'P-256' ? 'ES256' : 
                              algorithm.namedCurve === 'P-384' ? 'ES384' : 'ES512';
                    } else if (algorithm.name === 'RSASSA-PKCS1-v1_5') {
                        alg = 'RS256';
                    } else if (algorithm.name === 'RSA-PSS') {
                        alg = 'PS256';
                    } else {
                        return { error: `Unsupported algorithm: ${algorithm.name}` };
                    }
                    
                    // If we don't have the public key JWK, try to derive it
                    if (!publicKeyJwk) {
                        // For ECDSA, we might be able to export if the key allows
                        // This will fail for non-extractable keys, which is fine
                        try {
                            // Try to find matching public key in same storage
                            // For now, return error
                            return {
                                error: 'Could not export public key JWK',
                                suggestion: 'The public key is needed for the DPoP header. Try finding both keys.'
                            };
                        } catch (e) {}
                    }
                    
                    // Build DPoP proof JWT
                    const header = {
                        typ: 'dpop+jwt',
                        alg: alg,
                        jwk: publicKeyJwk
                    };
                    
                    const payload = {
                        htm: method.toUpperCase(),
                        htu: url,
                        iat: Math.floor(Date.now() / 1000),
                        jti: generateUUID()
                    };
                    
                    // Add nonce if provided
                    if (nonce) {
                        payload.nonce = nonce;
                    }
                    
                    // Add access token hash if provided
                    if (accessToken) {
                        payload.ath = await sha256(accessToken);
                    }
                    
                    // Create signing input
                    const headerB64 = base64UrlEncode(JSON.stringify(header));
                    const payloadB64 = base64UrlEncode(JSON.stringify(payload));
                    const signingInput = `${headerB64}.${payloadB64}`;
                    
                    // Sign
                    const signatureParams = algorithm.name === 'ECDSA' 
                        ? { name: 'ECDSA', hash: { name: 'SHA-256' } }
                        : algorithm.name === 'RSA-PSS'
                        ? { name: 'RSA-PSS', saltLength: 32 }
                        : { name: 'RSASSA-PKCS1-v1_5' };
                    
                    const signature = await crypto.subtle.sign(
                        signatureParams,
                        privateKey,
                        new TextEncoder().encode(signingInput)
                    );
                    
                    const signatureB64 = base64UrlEncode(signature);
                    const proof = `${signingInput}.${signatureB64}`;
                    
                    return {
                        proof: proof,
                        algorithm: alg,
                        method: method,
                        url: url,
                        jti: payload.jti,
                        iat: payload.iat
                    };
                    
                } catch (e) {
                    return { error: e.message, stack: e.stack };
                }
            }""", {
                "method": method,
                "url": url,
                "accessToken": access_token,
                "nonce": nonce,
                "dbName": db_name,
                "storeName": store_name,
                "keyId": key_id
            })
            
            if result.get("error"):
                return {"error": result["error"], "suggestion": result.get("suggestion")}
            
            return {
                "status": "signed",
                "dpop_proof": result["proof"],
                "algorithm": result["algorithm"],
                "claims": {
                    "htm": method,
                    "htu": url,
                    "jti": result["jti"],
                    "iat": result["iat"]
                },
                "usage": f'Add header: DPoP: {result["proof"]}'
            }
            
        except Exception as e:
            self.state.last_error = str(e)
            return {"error": str(e)}
    
    async def get_cookies(self, domain: Optional[str] = None) -> Dict[str, Any]:
        """Get all cookies, optionally filtered by domain."""
        if not self._context:
            return {"error": "Browser not launched"}
        
        try:
            cookies = await self._context.cookies()
            
            if domain:
                cookies = [c for c in cookies if domain in c.get("domain", "")]
            
            return {
                "status": "success",
                "count": len(cookies),
                "cookies": cookies
            }
        except Exception as e:
            return {"error": str(e)}
    
    async def get_storage(self) -> Dict[str, Any]:
        """Get localStorage and sessionStorage contents."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            storage = await self._page.evaluate("""() => {
                return {
                    localStorage: Object.fromEntries(
                        Object.keys(localStorage).map(k => [k, localStorage.getItem(k)])
                    ),
                    sessionStorage: Object.fromEntries(
                        Object.keys(sessionStorage).map(k => [k, sessionStorage.getItem(k)])
                    )
                };
            }""")
            
            self.state.local_storage = storage.get("localStorage", {})
            self.state.session_storage = storage.get("sessionStorage", {})
            
            return {
                "status": "success",
                "localStorage": self.state.local_storage,
                "sessionStorage": self.state.session_storage
            }
        except Exception as e:
            return {"error": str(e)}
    
    async def execute_js(self, script: str) -> Dict[str, Any]:
        """Execute arbitrary JavaScript in the page context."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            result = await self._page.evaluate(script)
            return {
                "status": "success",
                "result": result
            }
        except Exception as e:
            return {"error": str(e)}
    
    async def get_intercepted_requests(self, 
                                       url_filter: Optional[str] = None,
                                       limit: int = 50) -> Dict[str, Any]:
        """Get intercepted requests, optionally filtered."""
        requests = self.state.intercepted_requests
        
        if url_filter:
            requests = [r for r in requests if url_filter in r.get("url", "")]
        
        return {
            "status": "success",
            "count": len(requests),
            "requests": requests[-limit:]
        }
    
    async def screenshot(self, path: Optional[str] = None) -> Dict[str, Any]:
        """Take a screenshot of the current page."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            if not path:
                path = str(Path.home() / ".vexor" / "screenshots" / 
                          f"screenshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png")
            
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            await self._page.screenshot(path=path)
            
            return {
                "status": "success",
                "path": path
            }
        except Exception as e:
            return {"error": str(e)}
    
    async def click(self, selector: str, timeout: int = 30000) -> Dict[str, Any]:
        """Click an element by CSS selector."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            await self._page.click(selector, timeout=timeout)
            await self._page.wait_for_load_state("networkidle", timeout=10000)
            return {
                "status": "clicked",
                "selector": selector,
                "url": self._page.url
            }
        except Exception as e:
            return {"error": str(e), "selector": selector}
    
    async def fill(self, selector: str, value: str, timeout: int = 30000) -> Dict[str, Any]:
        """Fill an input field with text."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            await self._page.fill(selector, value, timeout=timeout)
            return {
                "status": "filled",
                "selector": selector,
                "value_length": len(value)
            }
        except Exception as e:
            return {"error": str(e), "selector": selector}
    
    async def type_text(self, selector: str, text: str, delay: int = 50) -> Dict[str, Any]:
        """Type text into an element (simulates keystrokes)."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            await self._page.type(selector, text, delay=delay)
            return {
                "status": "typed",
                "selector": selector,
                "text_length": len(text)
            }
        except Exception as e:
            return {"error": str(e), "selector": selector}
    
    async def press_key(self, key: str, selector: Optional[str] = None) -> Dict[str, Any]:
        """Press a keyboard key (Enter, Tab, Escape, etc.)."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            if selector:
                await self._page.press(selector, key)
            else:
                await self._page.keyboard.press(key)
            return {"status": "pressed", "key": key}
        except Exception as e:
            return {"error": str(e)}
    
    async def get_page_content(self) -> Dict[str, Any]:
        """Get the current page's text content and structure."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            content = await self._page.evaluate("""() => {
                // Get visible text
                const getText = (el) => {
                    if (el.offsetParent === null && el.tagName !== 'BODY') return '';
                    return el.innerText || '';
                };
                
                // Get interactive elements
                const interactives = [];
                document.querySelectorAll('button, a, input, select, textarea, [role="button"], [onclick]').forEach((el, i) => {
                    if (el.offsetParent === null && el.tagName !== 'BODY') return;
                    const rect = el.getBoundingClientRect();
                    if (rect.width === 0 || rect.height === 0) return;
                    
                    let selector = '';
                    if (el.id) selector = '#' + el.id;
                    else if (el.name) selector = `[name="${el.name}"]`;
                    else if (el.className && typeof el.className === 'string') {
                        selector = '.' + el.className.split(' ').filter(c => c).join('.');
                    }
                    
                    interactives.push({
                        tag: el.tagName.toLowerCase(),
                        type: el.type || null,
                        text: (el.innerText || el.value || el.placeholder || '').substring(0, 50),
                        selector: selector,
                        name: el.name || null,
                        id: el.id || null
                    });
                });
                
                return {
                    title: document.title,
                    url: window.location.href,
                    text: document.body.innerText.substring(0, 5000),
                    interactives: interactives.slice(0, 50)
                };
            }""")
            
            return {
                "status": "success",
                "title": content.get("title"),
                "url": content.get("url"),
                "text_preview": content.get("text", "")[:2000],
                "interactive_elements": content.get("interactives", [])
            }
        except Exception as e:
            return {"error": str(e)}
    
    async def wait_for_selector(self, selector: str, timeout: int = 30000, 
                                 state: str = "visible") -> Dict[str, Any]:
        """Wait for an element to appear."""
        if not self._page:
            return {"error": "Browser not launched"}
        
        try:
            await self._page.wait_for_selector(selector, timeout=timeout, state=state)
            return {"status": "found", "selector": selector}
        except Exception as e:
            return {"error": str(e), "selector": selector}
    
    async def close(self) -> Dict[str, Any]:
        """Close browser and cleanup."""
        try:
            if self._context:
                await self._context.close()
                self._context = None
            if self._playwright:
                await self._playwright.stop()
                self._playwright = None
            
            self._browser = None
            self._page = None
            self.state = BrowserState()
            
            return {"status": "closed"}
        except Exception as e:
            return {"error": str(e)}
    
    def get_state(self) -> Dict[str, Any]:
        """Get current browser state."""
        return {
            "launched": self.state.launched,
            "current_url": self.state.current_url,
            "cookies_count": len(self.state.cookies),
            "local_storage_keys": list(self.state.local_storage.keys()),
            "session_storage_keys": list(self.state.session_storage.keys()),
            "dpop_key_location": self.state.dpop_key_location,
            "dpop_key_handle": self.state.dpop_key_handle,
            "intercepted_requests_count": len(self.state.intercepted_requests),
            "last_error": self.state.last_error
        }


# Global browser instance (singleton for tool calls)
_browser_instance: Optional[BrowserManager] = None
_browser_loop: Optional[asyncio.AbstractEventLoop] = None


def get_browser() -> BrowserManager:
    """Get or create the global browser instance."""
    global _browser_instance
    if _browser_instance is None:
        _browser_instance = BrowserManager(headless=False)
    return _browser_instance


def get_browser_loop() -> asyncio.AbstractEventLoop:
    """Get or create the dedicated browser event loop."""
    global _browser_loop
    if _browser_loop is None or _browser_loop.is_closed():
        _browser_loop = asyncio.new_event_loop()
    return _browser_loop


def run_browser_async(coro):
    """Run a coroutine in the browser's dedicated event loop."""
    loop = get_browser_loop()
    return loop.run_until_complete(coro)


async def reset_browser():
    """Close and reset the global browser instance."""
    global _browser_instance, _browser_loop
    if _browser_instance:
        await _browser_instance.close()
        _browser_instance = None
    if _browser_loop and not _browser_loop.is_closed():
        _browser_loop.stop()
        _browser_loop = None


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import sys
    
    async def test_browser():
        browser = BrowserManager(headless=False)
        
        print("Launching browser...")
        result = await browser.launch()
        print(f"Launch result: {result}")
        
        if len(sys.argv) > 1:
            url = sys.argv[1]
            print(f"\nNavigating to {url}...")
            result = await browser.navigate(url)
            print(f"Navigate result: {result}")
            
            print("\nWaiting for auth (30s timeout)...")
            result = await browser.wait_for_auth(timeout=30)
            print(f"Auth result: {result}")
            
            print("\nSearching for DPoP key...")
            result = await browser.find_dpop_key()
            print(f"DPoP search result: {result}")
            
            print("\nGetting storage...")
            result = await browser.get_storage()
            print(f"Storage keys: localStorage={list(result.get('localStorage', {}).keys())}")
        
        print("\nBrowser state:")
        print(browser.get_state())
        
        input("\nPress Enter to close browser...")
        await browser.close()
    
    asyncio.run(test_browser())
