#!/usr/bin/env python3
"""
Session Management - Full pentest session tracking with ***REMOVED*** backend

Uses ***REMOVED*** for storage instead of SQLite/Drizzle ORM.

This is the central orchestration point for:
- Session lifecycle (create, fork, archive, share)
- Message/conversation history
- HTTP request tracking
- Credential management
- Vulnerability reporting with dedup
- Request queue management

Usage:
    from session import Session, SessionManager
    
    # Create a session manager
    manager = SessionManager(palace_path="~/.***REMOVED***/pentest", project="target-app")
    
    # Create a new session
    session = manager.create_session(title="API Security Assessment")
    
    # Add requests
    session.add_request({
        'method': 'POST',
        'normalized_path': '/api/users/{id}',
        'raw_request': 'POST /api/users/123 HTTP/1.1...',
        'credential_id': 'cred_001'
    })
    
    # Report vulnerabilities
    session.add_vulnerability({
        'title': 'IDOR in User Profile',
        'severity': 'high',
        'endpoint': 'GET /api/users/{id}',
        ...
    })
    
    # Get session context for agents
    context = session.get_context_for_agent()
"""

import json
import hashlib
import logging
import uuid
from datetime import datetime

log = logging.getLogger("vexor.session")
from pathlib import Path
from typing import Optional, List, Dict, Any, Union, Generator
from dataclasses import dataclass, asdict, field
from enum import Enum

try:
    from .models import CWE_MAP, Severity, Vulnerability, VulnerabilityPoC, severity_key
except ImportError:
    from models import CWE_MAP, Severity, Vulnerability, VulnerabilityPoC, severity_key

# ***REMOVED*** imports
try:
    from ***REMOVED*** import get_collection
    from ***REMOVED*** import add_drawer
    from ***REMOVED*** import search_memories
    ***REMOVED*** = True
except ImportError:
    ***REMOVED*** = False

# Atomic writes
try:
    from safe_session import SafeSessionWriter
except ImportError:
    from vexor.safe_session import SafeSessionWriter

# Indexed session/project catalog (replaces the O(n) directory walk)
try:
    from catalog import Catalog
except ImportError:
    from vexor.catalog import Catalog

# Secret redaction
try:
    from credentials import redact_dict
except ImportError:
    try:
        from vexor.credentials import redact_dict
    except ImportError:
        redact_dict = None  # no-op if not available


# ============================================================================
# Enums and Constants
# ============================================================================

class RequestStatus(str, Enum):
    QUEUED = "queued"
    PROCESSING = "processing"
    PROCESSED = "processed"


COMMON_AUTH_HEADERS = [
    "authorization",
    "cookie",
    "x-auth-token",
    "x-api-key",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
]


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class SessionInfo:
    """Session metadata"""
    id: str
    slug: str
    project_id: str
    directory: str
    title: str
    version: str = "1.0.0"
    parent_id: Optional[str] = None
    share_url: Optional[str] = None
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)
    time_updated: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)
    time_archived: Optional[float] = None


@dataclass
class Message:
    """Chat message"""
    id: str
    session_id: str
    role: str  # "user" | "assistant"
    content: str
    model_id: Optional[str] = None
    provider_id: Optional[str] = None
    parent_id: Optional[str] = None  # For assistant messages, links to user message
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class Request:
    """HTTP request captured from proxy/browser"""
    id: str
    session_id: str
    method: str
    normalized_path: str
    raw_request: Optional[str] = None
    credential_id: Optional[str] = None
    body_hash: Optional[str] = None
    query_hash: Optional[str] = None
    status: str = "queued"
    # Response fields
    response_status: Optional[int] = None
    response_content_type: Optional[str] = None
    response_size: Optional[int] = None
    processed_response: Optional[str] = None
    # Proxy enrichment
    trigger_element: Optional[str] = None
    element_roles: Optional[List[str]] = None
    page_url: Optional[str] = None
    page_visited_by: Optional[List[str]] = None
    # Normalization
    scheme: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    origin: Optional[str] = None
    template_id: Optional[str] = None
    # UI Context (from Burp/browser enrichment)
    ui_context: Optional[Dict[str, Any]] = None  # {form_name, fields, hidden_params, etc.}
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)
    time_updated: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class Credential:
    """Captured authentication credential"""
    id: str
    session_id: str
    label: str
    headers: Dict[str, str] = field(default_factory=dict)
    container_id: Optional[str] = None
    role_id: Optional[str] = None
    # JWT/Token claims extracted from the credential
    claims: Optional[Dict[str, Any]] = None
    # User ID if discovered from claims or response
    user_id: Optional[str] = None
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)
    time_updated: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class Role:
    """Discovered user role"""
    id: str
    session_id: str
    name: str
    level: Optional[int] = None
    permissions: List[str] = field(default_factory=list)
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class Object:
    """Discovered data entity"""
    id: str
    session_id: str
    name: str
    fields: List[str] = field(default_factory=list)
    sensitive_fields: List[str] = field(default_factory=list)
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class Function:
    """Discovered endpoint function"""
    id: str
    session_id: str
    endpoint: str
    method: str
    action_type: str  # create, read, update, delete
    description: Optional[str] = None
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class ObjectValue:
    """Discovered object ID value for IDOR testing"""
    id: str
    session_id: str
    object_id: str
    field: str
    value: str
    credential_id: str
    time_created: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


@dataclass
class RetestItem:
    """Item in retest queue"""
    endpoint: str
    reason: str
    priority: str = "medium"
    time_added: float = field(default_factory=lambda: datetime.now().timestamp() * 1000)


# ============================================================================
# Session Class
# ============================================================================

class Session:
    """
    A single pentest session with all associated data.
    """
    
    ROOMS = [
        "messages", "requests", "credentials", "roles", 
        "objects", "functions", "object_values", "vulnerabilities", "retest_queue"
    ]
    
    _writers = {}  # ponytail: class-level cache of SafeSessionWriter per path

    def _writer_for(self, path: str) -> SafeSessionWriter:
        """Get or create a SafeSessionWriter for a given path."""
        if path not in Session._writers:
            Session._writers[path] = SafeSessionWriter(path)
        return Session._writers[path]
    
    def __init__(self, info: SessionInfo, palace_path: Path, collection=None):
        self.info = info
        self.palace_path = palace_path
        self._collection = collection
        self._credential_store = None
        
        # In-memory state
        self.messages: List[Message] = []
        self.requests: Dict[str, Request] = {}
        self.credentials: Dict[str, Credential] = {}
        self.roles: Dict[str, Role] = {}
        self.objects: Dict[str, Object] = {}
        self.functions: Dict[str, Function] = {}
        self.object_values: List[ObjectValue] = []
        self.vulnerabilities: Dict[str, Vulnerability] = {}
        self.retest_queue: List[RetestItem] = []
        
        # ID counters
        self._counters = {
            'message': 0, 'request': 0, 'credential': 0, 'role': 0,
            'object': 0, 'function': 0, 'object_value': 0, 'vulnerability': 0
        }
        
        # Initialize storage directories
        self._init_storage()
        self._load_state()
    
    def _init_storage(self):
        """Initialize directory structure."""
        session_dir = self.palace_path / "sessions" / self.info.id
        for room in self.ROOMS:
            (session_dir / room).mkdir(parents=True, exist_ok=True)
    
    def _load_state(self):
        """Load state from JSON files."""
        session_dir = self.palace_path / "sessions" / self.info.id
        
        # Load each room
        for room in self.ROOMS:
            state_file = session_dir / room / "state.json"
            if state_file.exists():
                try:
                    with open(state_file) as f:
                        data = json.load(f)
                        self._load_room_data(room, data)
                except Exception as e:
                    print(f"Warning: Could not load {room}: {e}")
        
        # Update counters
        self._counters['message'] = len(self.messages)
        self._counters['request'] = len(self.requests)
        self._counters['credential'] = len(self.credentials)
        self._counters['role'] = len(self.roles)
        self._counters['object'] = len(self.objects)
        self._counters['function'] = len(self.functions)
        self._counters['object_value'] = len(self.object_values)
        self._counters['vulnerability'] = len(self.vulnerabilities)
    
    def _load_room_data(self, room: str, data: Any):
        """Load data into the appropriate room."""
        if room == "messages":
            self.messages = [Message(**m) for m in data]
        elif room == "requests":
            self.requests = {k: Request(**v) for k, v in data.items()}
        elif room == "credentials":
            self.credentials = {k: Credential(**v) for k, v in data.items()}
        elif room == "roles":
            self.roles = {k: Role(**v) for k, v in data.items()}
        elif room == "objects":
            self.objects = {k: Object(**v) for k, v in data.items()}
        elif room == "functions":
            self.functions = {k: Function(**v) for k, v in data.items()}
        elif room == "object_values":
            self.object_values = [ObjectValue(**v) for v in data]
        elif room == "vulnerabilities":
            self.vulnerabilities = {k: Vulnerability(**v) for k, v in data.items()}
        elif room == "retest_queue":
            self.retest_queue = [RetestItem(**r) for r in data]
    
    def _save_room(self, room: str):
        """Save a room's state to JSON file."""
        session_dir = self.palace_path / "sessions" / self.info.id
        state_file = session_dir / room / "state.json"
        
        data = self._get_room_data(room)
        # Redact secrets before persisting
        if redact_dict and hasattr(self, '_credential_store') and self._credential_store:
            if isinstance(data, dict):
                data = redact_dict(data, self._credential_store)
            elif isinstance(data, list):
                data = [redact_dict(item, self._credential_store) if isinstance(item, dict) else item for item in data]
        writer = self._writer_for(str(state_file))
        writer.write(data)
    
    def _get_room_data(self, room: str) -> Any:
        """Get serializable data for a room."""
        if room == "messages":
            return [asdict(m) for m in self.messages]
        elif room == "requests":
            return {k: asdict(v) for k, v in self.requests.items()}
        elif room == "credentials":
            return {k: asdict(v) for k, v in self.credentials.items()}
        elif room == "roles":
            return {k: asdict(v) for k, v in self.roles.items()}
        elif room == "objects":
            return {k: asdict(v) for k, v in self.objects.items()}
        elif room == "functions":
            return {k: asdict(v) for k, v in self.functions.items()}
        elif room == "object_values":
            return [asdict(v) for v in self.object_values]
        elif room == "vulnerabilities":
            return {k: v.to_dict() for k, v in self.vulnerabilities.items()}
        elif room == "retest_queue":
            return [asdict(r) for r in self.retest_queue]
        return {}
    
    def _generate_id(self, prefix: str) -> str:
        """Generate a unique ID."""
        self._counters[prefix] += 1
        timestamp = int(datetime.now().timestamp() * 1000)
        return f"{prefix}_{timestamp}_{self._counters[prefix]:04d}"
    
    def _index_in_***REMOVED***(self, room: str, item_id: str, content: str):
        """Index item in ***REMOVED*** for semantic search."""
        if not ***REMOVED*** or not self._collection:
            return
        try:
            add_drawer(
                collection=self._collection,
                wing=self.info.project_id,
                room=f"session_{self.info.id}_{room}",
                content=content,
                source_file=f"{room}/{item_id}.txt",
                chunk_index=0,
                agent="pentest-session"
            )
        except Exception:
            pass
    
    # ========================================================================
    # Message Management
    # ========================================================================
    
    def add_message(self, role: str, content: str, **kwargs) -> Message:
        """Add a chat message."""
        msg_id = self._generate_id('message')
        msg = Message(
            id=msg_id,
            session_id=self.info.id,
            role=role,
            content=content,
            model_id=kwargs.get('model_id'),
            provider_id=kwargs.get('provider_id'),
            parent_id=kwargs.get('parent_id')
        )
        self.messages.append(msg)
        self._save_room("messages")
        self._touch()
        return msg
    
    def get_messages(self, limit: Optional[int] = None) -> List[Message]:
        """Get messages, optionally limited."""
        if limit:
            return self.messages[-limit:]
        return self.messages
    
    # ========================================================================
    # Request Management
    # ========================================================================
    
    def add_request(self, data: Dict[str, Any]) -> Request:
        """Add an HTTP request."""
        req_id = self._generate_id('request')
        
        method = data.get('method', 'GET')
        normalized_path = data.get('normalized_path', '/')
        
        # Auto-generate template_id if not provided
        template_id = data.get('template_id')
        if not template_id:
            template_id = self.get_template_id(method, normalized_path)
        
        req = Request(
            id=req_id,
            session_id=self.info.id,
            method=method,
            normalized_path=normalized_path,
            raw_request=data.get('raw_request'),
            credential_id=data.get('credential_id'),
            body_hash=self._hash(data.get('body')) if data.get('body') else None,
            query_hash=self._hash_query_keys(data.get('query')) if data.get('query') else None,
            response_status=data.get('response_status'),
            response_content_type=data.get('response_content_type'),
            response_size=data.get('response_size'),
            processed_response=data.get('processed_response'),
            trigger_element=data.get('trigger_element'),
            element_roles=data.get('element_roles'),
            page_url=data.get('page_url'),
            page_visited_by=data.get('page_visited_by'),
            scheme=data.get('scheme'),
            host=data.get('host'),
            port=data.get('port'),
            origin=data.get('origin'),
            template_id=template_id,
            ui_context=data.get('ui_context')
        )
        
        self.requests[req_id] = req
        self._save_room("requests")
        self._touch()
        
        # Index for search
        content = f"REQUEST: {req.method} {req.normalized_path}\nCredential: {req.credential_id or 'N/A'}"
        self._index_in_***REMOVED***("requests", req_id, content)
        
        return req
    
    def request_exists(self, method: str, normalized_path: str, 
                      origin: Optional[str] = None,
                      body_hash: Optional[str] = None,
                      query_hash: Optional[str] = None) -> bool:
        """Check if a similar request already exists (for deduplication)."""
        for req in self.requests.values():
            if req.method != method:
                continue
            if req.normalized_path != normalized_path:
                continue
            if origin and req.origin != origin:
                continue
            if body_hash and req.body_hash != body_hash:
                continue
            if query_hash and req.query_hash != query_hash:
                continue
            return True
        return False
    
    def update_request_status(self, request_id: str, status: str):
        """Update request processing status."""
        if request_id in self.requests:
            self.requests[request_id].status = status
            self.requests[request_id].time_updated = datetime.now().timestamp() * 1000
            self._save_room("requests")
    
    def get_requests(self, status: Optional[str] = None) -> List[Request]:
        """Get requests, optionally filtered by status."""
        reqs = list(self.requests.values())
        if status:
            reqs = [r for r in reqs if r.status == status]
        return reqs
    
    def get_request_by_id(self, request_id: str) -> Optional[Request]:
        """Get a specific request by ID."""
        return self.requests.get(request_id)
    
    @staticmethod
    def _hash(value: Optional[str]) -> Optional[str]:
        """Hash a value for deduplication."""
        if not value:
            return None
        return hashlib.sha256(value.encode()).hexdigest()[:16]
    
    @staticmethod
    def _hash_query_keys(query: Optional[str]) -> Optional[str]:
        """Hash query parameter keys (not values) for deduplication."""
        if not query:
            return None
        # Parse query string and extract keys
        from urllib.parse import parse_qs
        params = parse_qs(query)
        keys = sorted(params.keys())
        if not keys:
            return None
        return hashlib.sha256(','.join(keys).encode()).hexdigest()[:16]
    
    @staticmethod
    def normalize_path_to_template(path: str) -> str:
        """
        Normalize a URL path to a template by replacing IDs with placeholders.
        
        Examples:
            /api/users/123 → /api/users/{id}
            /api/orders/550e8400-e29b-41d4-a716-446655440000 → /api/orders/{id}
            /api/v1/users/123/orders/456 → /api/v1/users/{id}/orders/{id}
            /users/123/profile → /users/{id}/profile
        """
        import re
        
        # Split path into segments
        segments = path.split('/')
        normalized = []
        
        for segment in segments:
            if not segment:
                normalized.append(segment)
                continue
            
            # Check for UUID pattern (standard UUID format)
            if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', segment, re.IGNORECASE):
                normalized.append('{id}')
            # Check for pure numeric ID
            elif re.match(r'^\d+$', segment):
                normalized.append('{id}')
            # Check for MongoDB ObjectId (24 hex chars)
            elif re.match(r'^[0-9a-f]{24}$', segment, re.IGNORECASE):
                normalized.append('{id}')
            # Check for short hash-like IDs (8-16 hex chars, but not common words)
            elif re.match(r'^[0-9a-f]{8,16}$', segment, re.IGNORECASE) and not segment.isalpha():
                normalized.append('{id}')
            # Check for base64-like tokens (long alphanumeric strings)
            elif re.match(r'^[A-Za-z0-9_-]{20,}$', segment) and not segment.isalpha():
                normalized.append('{token}')
            else:
                normalized.append(segment)
        
        return '/'.join(normalized)
    
    def get_template_id(self, method: str, path: str) -> str:
        """Generate a template ID for deduplication and grouping."""
        template_path = self.normalize_path_to_template(path)
        return f"{method}:{template_path}"
    
    def get_requests_by_template(self, template_id: str) -> List[Request]:
        """Get all requests matching a template ID."""
        return [r for r in self.requests.values() if r.template_id == template_id]
    
    def get_processing_queue(self) -> List[Request]:
        """Get requests in the processing queue (status=queued)."""
        return [r for r in self.requests.values() if r.status == "queued"]
    
    def get_current_request(self) -> Optional[Request]:
        """Get the currently processing request (status=processing)."""
        for req in self.requests.values():
            if req.status == "processing":
                return req
        return None
    
    def set_request_processing(self, request_id: str) -> bool:
        """Mark a request as processing. Returns False if request not found."""
        if request_id not in self.requests:
            return False
        self.requests[request_id].status = "processing"
        self.requests[request_id].time_updated = datetime.now().timestamp() * 1000
        self._save_room("requests")
        return True
    
    def set_request_processed(self, request_id: str) -> bool:
        """Mark a request as processed. Returns False if request not found."""
        if request_id not in self.requests:
            return False
        self.requests[request_id].status = "processed"
        self.requests[request_id].time_updated = datetime.now().timestamp() * 1000
        self._save_room("requests")
        return True
    
    # ========================================================================
    # Credential Management
    # ========================================================================
    
    def add_credential(self, data: Dict[str, Any]) -> Credential:
        """Add a captured credential."""
        cred_id = self._generate_id('credential')
        
        # Extract JWT claims if present
        headers = data.get('headers', {})
        claims = self.extract_jwt_claims(headers)
        
        cred = Credential(
            id=cred_id,
            session_id=self.info.id,
            label=data.get('label', f'credential-{cred_id}'),
            headers=headers,
            container_id=data.get('container_id'),
            role_id=data.get('role_id'),
            claims=claims,
            user_id=data.get('user_id')
        )
        
        self.credentials[cred_id] = cred
        self._save_room("credentials")
        self._touch()
        
        content = f"CREDENTIAL: {cred.label}\nHeaders: {', '.join(cred.headers.keys())}"
        self._index_in_***REMOVED***("credentials", cred_id, content)
        
        return cred
    
    def get_credential(self, credential_id: str) -> Optional[Credential]:
        """Get credential by ID."""
        return self.credentials.get(credential_id)
    
    def get_credential_by_container(self, container_id: str) -> Optional[Credential]:
        """Get credential by Firefox container ID."""
        for cred in self.credentials.values():
            if cred.container_id == container_id:
                return cred
        return None
    
    def credential_exists(self, label: str) -> bool:
        """Check if credential with label exists."""
        return any(c.label == label for c in self.credentials.values())
    
    def link_credential_to_role(self, credential_id: str, role_id: str):
        """Link a credential to a discovered role."""
        if credential_id in self.credentials:
            self.credentials[credential_id].role_id = role_id
            self.credentials[credential_id].time_updated = datetime.now().timestamp() * 1000
            self._save_room("credentials")
    
    def update_credential_claims(self, credential_id: str, claims: Dict[str, Any] = None,
                                  user_id: str = None, role_id: str = None):
        """Update credential with discovered claims, user_id, or role."""
        if credential_id not in self.credentials:
            return False
        
        cred = self.credentials[credential_id]
        if claims is not None:
            cred.claims = claims
        if user_id is not None:
            cred.user_id = user_id
        if role_id is not None:
            cred.role_id = role_id
        cred.time_updated = datetime.now().timestamp() * 1000
        self._save_room("credentials")
        return True
    
    def get_credentials_by_role(self, role_id: str) -> List[Credential]:
        """Get all credentials linked to a specific role."""
        return [c for c in self.credentials.values() if c.role_id == role_id]
    
    @staticmethod
    def extract_jwt_claims(headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """Extract JWT claims from Authorization header."""
        auth = headers.get('Authorization') or headers.get('authorization')
        if not auth:
            return None
        
        token = auth[7:].strip() if auth.lower().startswith('bearer ') else auth.strip()
        
        try:
            import base64
            parts = token.split('.')
            if len(parts) != 3:
                return None
            
            payload = parts[1]
            # Add padding if needed
            padding = 4 - len(payload) % 4
            if padding != 4:
                payload += '=' * padding
            
            decoded = base64.urlsafe_b64decode(payload)
            return json.loads(decoded)
        except Exception:
            return None
    
    # ========================================================================
    # Role Management
    # ========================================================================
    
    def add_role(self, data: Dict[str, Any]) -> Role:
        """Add a discovered role."""
        role_id = self._generate_id('role')
        
        role = Role(
            id=role_id,
            session_id=self.info.id,
            name=data.get('name', f'role-{role_id}'),
            level=data.get('level'),
            permissions=data.get('permissions', [])
        )
        
        self.roles[role_id] = role
        self._save_room("roles")
        self._touch()
        
        return role
    
    # ========================================================================
    # Object Management
    # ========================================================================
    
    def add_object(self, data: Dict[str, Any]) -> Object:
        """Add a discovered data object."""
        obj_id = self._generate_id('object')
        
        obj = Object(
            id=obj_id,
            session_id=self.info.id,
            name=data.get('name', f'object-{obj_id}'),
            fields=data.get('fields', []),
            sensitive_fields=data.get('sensitive_fields', [])
        )
        
        self.objects[obj_id] = obj
        self._save_room("objects")
        self._touch()
        
        return obj
    
    # ========================================================================
    # Function Management
    # ========================================================================
    
    def add_function(self, data: Dict[str, Any]) -> Function:
        """Add a discovered endpoint function."""
        func_id = self._generate_id('function')
        
        func = Function(
            id=func_id,
            session_id=self.info.id,
            endpoint=data.get('endpoint', '/'),
            method=data.get('method', 'GET'),
            action_type=data.get('action_type', 'read'),
            description=data.get('description')
        )
        
        self.functions[func_id] = func
        self._save_room("functions")
        self._touch()
        
        return func
    
    # ========================================================================
    # Object Value Management (for IDOR testing)
    # ========================================================================
    
    def add_object_value(self, data: Dict[str, Any]) -> ObjectValue:
        """Add a discovered object ID value."""
        val_id = self._generate_id('object_value')
        
        val = ObjectValue(
            id=val_id,
            session_id=self.info.id,
            object_id=data.get('object_id', ''),
            field=data.get('field', 'id'),
            value=str(data.get('value', '')),
            credential_id=data.get('credential_id', '')
        )
        
        self.object_values.append(val)
        self._save_room("object_values")
        self._touch()
        
        return val
    
    # ========================================================================
    # Vulnerability Management
    # ========================================================================
    
    def add_vulnerability(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Add a vulnerability with automatic deduplication.
        
        Returns {'duplicate': False, 'id': '...'} or {'duplicate': True, 'existing_id': '...'}
        """
        # Dedup: same endpoint + attack_vector
        for existing in self.vulnerabilities.values():
            if (existing.endpoint and data.get('endpoint') and
                existing.endpoint == data.get('endpoint')):
                if data.get('attack_vector') and existing.attack_vector:
                    if existing.attack_vector == data.get('attack_vector'):
                        return {'duplicate': True, 'existing_id': existing.id}
                elif not data.get('attack_vector') and not existing.attack_vector:
                    return {'duplicate': True, 'existing_id': existing.id}
        
        vuln_id = self._generate_id('vulnerability')
        position = len(self.vulnerabilities)
        
        attack_vector = data.get('attack_vector') or data.get('type')
        classification = CWE_MAP.get((attack_vector or '').lower().replace(' ', '_').replace('-', '_'), {})
        raw_poc = data.get('poc')
        poc = VulnerabilityPoC(description=data.get('poc_description', 'Proof of Concept'), request=raw_poc) if raw_poc else None
        
        vuln = Vulnerability(
            id=vuln_id,
            session_id=self.info.id,
            severity=Severity(data.get('severity', 'medium').lower()),
            title=data.get('title', 'Untitled'),
            description=data.get('description', ''),
            target=data.get('target'),
            endpoint=data.get('endpoint'),
            parameter=data.get('parameter'),
            attack_vector=attack_vector,
            cwe_id=data.get('cwe_id') or classification.get('cwe'),
            cwe_name=data.get('cwe_name') or classification.get('name'),
            owasp_category=data.get('owasp_category') or classification.get('owasp'),
            cvss_score=data.get('cvss_score'),
            cvss_vector=data.get('cvss_vector'),
            poc=poc,
            baseline_request=data.get('baseline_request'),
            baseline_response=data.get('baseline_response'),
            exploit_request=data.get('exploit_request'),
            exploit_response=data.get('exploit_response'),
            impact=data.get('impact') or data.get('business_impact'),
            remediation=data.get('remediation') or data.get('recommendation'),
            references=data.get('references', []),
            message_id=data.get('message_id'),
            file=data.get('file'),
            line_start=data.get('line_start'),
            line_end=data.get('line_end'),
            steps_to_reproduce=data.get('steps_to_reproduce'),
            status=data.get('status', 'open'),
            position=position,
            discovered_by=data.get('discovered_by', 'vexor'),
            verified=data.get('verified', False),
            false_positive=data.get('false_positive', False),
        )
        
        self.vulnerabilities[vuln_id] = vuln
        self._save_room("vulnerabilities")
        self._touch()
        
        # Index for search
        content = f"""VULNERABILITY: {vuln.title}
Severity: {vuln.severity}
Endpoint: {vuln.endpoint or 'N/A'}
CWE: {vuln.cwe_id or 'N/A'}
Description: {vuln.description[:500] if vuln.description else 'N/A'}
"""
        self._index_in_***REMOVED***("vulnerabilities", vuln_id, content)
        
        return {'duplicate': False, 'id': vuln_id, **vuln.to_dict()}
    
    def get_vulnerabilities(self, severity: Optional[str] = None,
                           status: Optional[str] = None) -> List[Vulnerability]:
        """Get vulnerabilities with optional filtering."""
        vulns = list(self.vulnerabilities.values())
        
        if severity:
            vulns = [v for v in vulns if v.severity == severity]
        if status:
            vulns = [v for v in vulns if v.status == status]
        
        # Sort by severity
        vulns.sort(key=lambda v: severity_key(v.severity))
        
        return vulns
    
    def get_vulnerability_detail(self, vuln_id: str) -> Optional[Vulnerability]:
        """Get full vulnerability details."""
        return self.vulnerabilities.get(vuln_id)
    
    # ========================================================================
    # Retest Queue Management
    # ========================================================================
    
    def add_retest(self, endpoint: str, reason: str, priority: str = "medium",
                   credential_id: str = None, vuln_id: str = None):
        """
        Add endpoint to retest queue.
        
        Args:
            endpoint: The endpoint path to retest (e.g., GET /api/users/{id})
            reason: Why the retest is needed (e.g., "New credential discovered", "Role escalation detected")
            priority: Priority level - "high", "medium", or "low"
            credential_id: Optional credential to use for retest
            vuln_id: Optional vulnerability ID that triggered this retest
        """
        # Check for duplicates
        for existing in self.retest_queue:
            if existing.endpoint == endpoint:
                # Update priority if higher
                _prio = {"high": 0, "medium": 1, "low": 2}
                if _prio.get(priority, 1) < _prio.get(existing.priority, 1):
                    existing.priority = priority
                    existing.reason = reason
                    self._save_room("retest_queue")
                return
        
        item = RetestItem(endpoint=endpoint, reason=reason, priority=priority)
        self.retest_queue.append(item)
        self._save_room("retest_queue")
    
    def get_retest_queue(self, priority: Optional[str] = None) -> List[RetestItem]:
        """Get retest queue items, sorted by priority."""
        items = self.retest_queue
        if priority:
            items = [r for r in items if r.priority == priority]
        
        _prio = {"high": 0, "medium": 1, "low": 2}
        items = sorted(items, key=lambda r: _prio.get(r.priority, 1))
        return items
    
    def pop_retest(self) -> Optional[RetestItem]:
        """Pop the highest priority item from the retest queue."""
        if not self.retest_queue:
            return None
        
        _prio = {"high": 0, "medium": 1, "low": 2}
        self.retest_queue.sort(key=lambda r: _prio.get(r.priority, 1))
        
        item = self.retest_queue.pop(0)
        self._save_room("retest_queue")
        return item
    
    def clear_retest(self, endpoint: str):
        """Remove endpoint from retest queue."""
        self.retest_queue = [r for r in self.retest_queue if r.endpoint != endpoint]
        self._save_room("retest_queue")
    
    def clear_all_retests(self):
        """Clear the entire retest queue."""
        self.retest_queue = []
        self._save_room("retest_queue")
    
    # ========================================================================
    # Memory Storage (key-value store for agent memory)
    # ========================================================================
    
    def memory_write(self, key: str, value: Any) -> bool:
        """
        Store a value in session memory.
        
        Args:
            key: The key to store under
            value: Any JSON-serializable value
        """
        if not hasattr(self, '_memory'):
            self._memory = {}
        
        self._memory[key] = {
            'value': value,
            'time': datetime.now().timestamp() * 1000
        }
        
        # Persist to file
        memory_file = self.palace_path / "sessions" / self.info.id / "memory.json"
        try:
            persist_data = self._memory
            if redact_dict and hasattr(self, '_credential_store') and self._credential_store:
                persist_data = redact_dict(self._memory, self._credential_store)
            writer = self._writer_for(str(memory_file))
            writer.write(persist_data)
            return True
        except Exception:
            return False
    
    def memory_delete(self, key: str) -> bool:
        """Delete a memory key and persist. Returns True if it existed."""
        if not hasattr(self, '_memory'):
            self._load_memory()
        if key not in self._memory:
            return False
        del self._memory[key]
        memory_file = self.palace_path / "sessions" / self.info.id / "memory.json"
        try:
            writer = self._writer_for(str(memory_file))
            writer.write(self._memory)
            return True
        except Exception:
            return False

    def memory_delete_prefix(self, prefix: str) -> int:
        """Delete every key starting with prefix. Returns count."""
        if not hasattr(self, '_memory'):
            self._load_memory()
        doomed = [k for k in self._memory if k.startswith(prefix)]
        for k in doomed:
            del self._memory[k]
        if doomed:
            memory_file = self.palace_path / "sessions" / self.info.id / "memory.json"
            try:
                self._writer_for(str(memory_file)).write(self._memory)
            except Exception:
                pass
        return len(doomed)

    # ── Scoped clearing ──────────────────────────────────────────────────
    # Manifest of which memory keys belong to which subsystem. The answer to
    # "what does clearing X touch" lives HERE, not at write sites.
    SESSION_STATE_KEYS = {
        "world":       {"exact": ["world_model", "world_model_v1", "world_model_v2",
                                  "world_model_v3", "endpoints_archive"], "prefix": []},
        "findings":    {"exact": ["_finding_store"], "prefix": ["constitutions_"]},
        "tests":       {"exact": ["test_cases"], "prefix": []},
        "agent_rx":    {"exact": [], "prefix": ["tool_result_", "subagent_"]},
        "credentials": {"exact": ["auth_headers", "auth_token", "auth_headers_user2",
                                  "credentials"], "prefix": []},
        "legacy":      {"exact": ["_structured_context", "structured_state",
                                  "compaction_summary"], "prefix": []},
    }

    def clear(self, scopes: List[str]) -> int:
        """Clear memory keys for the given scopes. Returns keys deleted."""
        n = 0
        for scope in scopes:
            spec = self.SESSION_STATE_KEYS.get(scope)
            if not spec:
                continue
            for key in spec["exact"]:
                n += 1 if self.memory_delete(key) else 0
            for prefix in spec["prefix"]:
                n += self.memory_delete_prefix(prefix)
        return n

    def clear_credentials_safe(self) -> int:
        """ponytail: credential keys are secrets — deleting them is a security
        fix, not data loss. No backup kept on purpose."""
        return self.clear(["credentials"])

    def memory_read(self, key: str) -> Optional[Any]:
        """
        Read a value from session memory.
        
        Args:
            key: The key to read
            
        Returns:
            The stored value, or None if not found
        """
        if not hasattr(self, '_memory'):
            self._load_memory()
        
        entry = self._memory.get(key)
        if entry:
            return entry.get('value')
        return None
    
    def memory_search(self, query: str) -> List[Dict[str, Any]]:
        """
        Search memory by key or value content.
        
        Args:
            query: Search query (case-insensitive)
            
        Returns:
            List of matching memory entries
        """
        if not hasattr(self, '_memory'):
            self._load_memory()
        
        query_lower = query.lower()
        results = []
        
        for key, entry in self._memory.items():
            value_str = json.dumps(entry['value']) if not isinstance(entry['value'], str) else entry['value']
            if query_lower in key.lower() or query_lower in value_str.lower():
                results.append({
                    'key': key,
                    'value': entry['value'],
                    'time': entry.get('time')
                })
        
        return results
    
    def memory_list(self) -> List[str]:
        """List all memory keys."""
        if not hasattr(self, '_memory'):
            self._load_memory()
        return list(self._memory.keys())
    
    def _load_memory(self):
        """Load memory from file."""
        self._memory = {}
        memory_file = self.palace_path / "sessions" / self.info.id / "memory.json"
        if memory_file.exists():
            try:
                with open(memory_file) as f:
                    self._memory = json.load(f)
            except Exception:
                pass
    
    # ========================================================================
    # Context for Agents
    # ========================================================================
    
    def get_context_for_agent(self, include_vulnerabilities: bool = True,
                              max_vulns: int = 30) -> str:
        """Get formatted session context for agent prompts."""
        parts = []
        
        # Credentials with claims
        if self.credentials:
            lines = [f"## Credentials ({len(self.credentials)})"]
            for cred in self.credentials.values():
                role_info = f" (role: {cred.role_id})" if cred.role_id else ""
                user_info = f" [user: {cred.user_id}]" if cred.user_id else ""
                lines.append(f"- {cred.label} [{cred.id}]{role_info}{user_info}")
                # Include key claims if available
                if cred.claims:
                    claim_parts = []
                    for key in ['sub', 'role', 'roles', 'scope', 'permissions']:
                        if key in cred.claims:
                            claim_parts.append(f"{key}={cred.claims[key]}")
                    if claim_parts:
                        lines.append(f"  Claims: {', '.join(claim_parts[:5])}")
            parts.append("\n".join(lines))
        
        # Roles
        if self.roles:
            lines = [f"## Roles ({len(self.roles)})"]
            for role in self.roles.values():
                perms = ', '.join(role.permissions[:5]) if role.permissions else 'none'
                lines.append(f"- {role.name}: {perms}")
            parts.append("\n".join(lines))
        
        # Objects
        if self.objects:
            lines = [f"## Objects ({len(self.objects)})"]
            for obj in self.objects.values():
                sensitive = ', '.join(obj.sensitive_fields) if obj.sensitive_fields else 'none'
                lines.append(f"- {obj.name}: sensitive=[{sensitive}]")
            parts.append("\n".join(lines))
        
        # Functions
        if self.functions:
            lines = [f"## Functions ({len(self.functions)})"]
            for func in list(self.functions.values())[:20]:
                lines.append(f"- {func.method} {func.endpoint} ({func.action_type})")
            if len(self.functions) > 20:
                lines.append(f"... and {len(self.functions) - 20} more")
            parts.append("\n".join(lines))
        
        # Object Values (for IDOR)
        if self.object_values:
            lines = [f"## Object Values ({len(self.object_values)})"]
            by_obj = {}
            for val in self.object_values:
                if val.object_id not in by_obj:
                    by_obj[val.object_id] = []
                by_obj[val.object_id].append(val)
            for obj_id, vals in list(by_obj.items())[:10]:
                val_list = ', '.join([f"{v.value} (cred: {v.credential_id})" for v in vals[:5]])
                lines.append(f"- {obj_id}: [{val_list}]")
            parts.append("\n".join(lines))
        
        # Vulnerabilities
        if include_vulnerabilities and self.vulnerabilities:
            lines = [f"## Vulnerabilities ({len(self.vulnerabilities)})"]
            for vuln in list(self.vulnerabilities.values())[:max_vulns]:
                lines.append(f"- [{vuln.severity.upper()}] {vuln.title}")
                if vuln.endpoint:
                    lines.append(f"  Endpoint: {vuln.endpoint}")
            if len(self.vulnerabilities) > max_vulns:
                lines.append(f"... and {len(self.vulnerabilities) - max_vulns} more")
            parts.append("\n".join(lines))
        
        # Retest Queue
        if self.retest_queue:
            lines = [f"## Retest Queue ({len(self.retest_queue)})"]
            for item in self.retest_queue[:10]:
                lines.append(f"- [{item.priority}] {item.endpoint}: {item.reason}")
            parts.append("\n".join(lines))
        
        return "\n\n".join(parts) if parts else "No session context available yet."
    
    # ========================================================================
    # Session Lifecycle
    # ========================================================================
    
    def _touch(self):
        """Update the session's updated timestamp."""
        self.info.time_updated = datetime.now().timestamp() * 1000
        self._save_info()
    
    def _save_info(self):
        """Save session info."""
        session_dir = self.palace_path / "sessions" / self.info.id
        info_file = session_dir / "info.json"
        writer = self._writer_for(str(info_file))
        writer.write(asdict(self.info))
    
    def set_title(self, title: str):
        """Update session title."""
        self.info.title = title
        self._touch()
    
    def archive(self):
        """Archive the session."""
        self.info.time_archived = datetime.now().timestamp() * 1000
        self._save_info()


# ============================================================================
# Session Manager
# ============================================================================

class SessionManager:
    """
    Manages multiple pentest sessions.
    """
    
    def __init__(self, palace_path: Union[str, Path], project: str = "default"):
        self.palace_path = Path(palace_path).expanduser()
        self.project = project
        
        # Initialize ***REMOVED***
        self._collection = None
        if ***REMOVED***:
            try:
                self._collection = get_collection(
                    str(self.palace_path),
                    collection_name="pentest_sessions",
                    create=True
                )
            except Exception as e:
                print(f"Warning: Could not initialize ***REMOVED***: {e}")
        
        # Ensure base directories exist
        (self.palace_path / "sessions").mkdir(parents=True, exist_ok=True)

        # Indexed catalog. One-shot migrate on first build (db absent) so the
        # catalog reflects any sessions created before it existed; after that
        # it's kept in sync by create/remove, so startup is never an O(n) walk.
        catalog_path = self.palace_path / "catalog.db"
        fresh = not catalog_path.exists()
        self.catalog = Catalog(catalog_path)
        self.catalog.upsert_project(self.project)
        self.catalog.touch_project(self.project)
        if fresh:
            self.catalog.migrate_from_dir(self.palace_path / "sessions")

    def create_session(self, title: Optional[str] = None,
                       parent_id: Optional[str] = None,
                       directory: Optional[str] = None) -> Session:
        """Create a new session."""
        session_id = self._generate_session_id()
        slug = self._generate_slug()
        
        if title is None:
            prefix = "Child session - " if parent_id else "New session - "
            title = prefix + datetime.now().isoformat()
        
        info = SessionInfo(
            id=session_id,
            slug=slug,
            project_id=self.project,
            directory=directory or str(Path.cwd()),
            title=title,
            parent_id=parent_id
        )
        
        # Save info
        session_dir = self.palace_path / "sessions" / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        
        writer = SafeSessionWriter(str(session_dir / "info.json"))
        writer.write(asdict(info))

        # Index it so listing never has to discover it by walking the dir.
        self.catalog.upsert_session(
            session_id=info.id,
            project_id=info.project_id,
            title=info.title,
            dir=str(session_dir),
            created_at=info.time_created,
            updated_at=info.time_updated,
        )

        return Session(info, self.palace_path, self._collection)

    def _read_info(self, session_id: str) -> Optional[SessionInfo]:
        """Load SessionInfo from the blob (the source of truth)."""
        info_file = self.palace_path / "sessions" / session_id / "info.json"
        if not info_file.exists():
            return None
        try:
            with open(info_file) as f:
                return SessionInfo(**json.load(f))
        except Exception:
            return None

    def get_session(self, session_id: str) -> Optional[Session]:
        """Get an existing session by ID."""
        info = self._read_info(session_id)
        if info is None:
            return None
        return Session(info, self.palace_path, self._collection)

    def list_sessions(self, limit: int = 100,
                      archived: bool = False) -> Generator[SessionInfo, None, None]:
        """List sessions for the current project, newest first.

        The catalog returns the project-scoped, update-ordered id set via an
        indexed query (no cross-project directory walk). Each yielded row is
        then hydrated from its blob — the source of truth — so the archived
        flag reflects Session.archive() even if the catalog is stale.
        """
        # ponytail: fetch cap 10k rows from the index; a project with more
        # sessions than that would truncate the oldest. Upgrade = keyset page.
        count = 0
        for row in self.catalog.list_sessions(self.project, limit=10000,
                                               include_archived=True):
            info = self._read_info(row["id"])
            if info is None:
                continue
            if not archived and info.time_archived:
                continue
            yield info
            count += 1
            if count >= limit:
                return

    def remove_session(self, session_id: str) -> bool:
        """Remove a session and all its data."""
        import shutil
        session_dir = self.palace_path / "sessions" / session_id
        if not session_dir.exists():
            self.catalog.delete(session_id)  # drop any stale index row too
            return False
        log.warning(f"Deleting session: {session_id}")
        shutil.rmtree(session_dir)
        self.catalog.delete(session_id)
        return True
    
    def fork_session(self, session_id: str, 
                     up_to_message_id: Optional[str] = None) -> Optional[Session]:
        """Fork an existing session."""
        original = self.get_session(session_id)
        if not original:
            return None
        
        # Generate forked title
        title = original.info.title
        if "(fork #" in title:
            import re
            match = re.search(r'\(fork #(\d+)\)$', title)
            if match:
                num = int(match.group(1))
                title = re.sub(r'\(fork #\d+\)$', f'(fork #{num + 1})', title)
        else:
            title = f"{title} (fork #1)"
        
        # Create new session
        new_session = self.create_session(
            title=title,
            directory=original.info.directory
        )
        
        # Copy messages up to the specified point
        for msg in original.messages:
            if up_to_message_id and msg.id >= up_to_message_id:
                break
            new_session.add_message(
                role=msg.role,
                content=msg.content,
                model_id=msg.model_id,
                provider_id=msg.provider_id
            )
        
        # Copy assessment state — otherwise a fork is just chat history.
        # Copy world/findings/tests; NEVER credentials (secrets don't travel)
        # or agent_rx scratch (per-run junk).
        _FORK_SCOPES = ("world", "findings", "tests")
        for scope in _FORK_SCOPES:
            spec = Session.SESSION_STATE_KEYS[scope]
            for key in spec["exact"]:
                val = original.memory_read(key)
                if val is not None:
                    new_session.memory_write(key, val)
            for prefix in spec["prefix"]:
                for key in original.memory_list():
                    if key.startswith(prefix):
                        new_session.memory_write(key, original.memory_read(key))
        
        return new_session
    
    def root_session(self, session_id: str) -> str:
        """Get the root session ID (follow parent chain)."""
        current = session_id
        for _ in range(10):  # Max depth
            session = self.get_session(current)
            if not session or not session.info.parent_id:
                return current
            current = session.info.parent_id
        return current
    
    def _generate_session_id(self) -> str:
        """Generate a unique session ID (descending for newest-first sorting)."""
        # Use max timestamp minus current for descending order
        max_ts = 9999999999999
        current_ts = int(datetime.now().timestamp() * 1000)
        descending_ts = max_ts - current_ts
        return f"session_{descending_ts}_{uuid.uuid4().hex[:8]}"
    
    def _generate_slug(self) -> str:
        """Generate a URL-friendly slug."""
        try:
            from .models import generate_slug
        except ImportError:
            from models import generate_slug
        return generate_slug()


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import sys
    
    palace_path = Path.home() / ".***REMOVED***" / "pentest-security"
    manager = SessionManager(palace_path, project="test-app")
    
    print(f"***REMOVED*** available: {***REMOVED***}")
    print(f"Palace path: {palace_path}")
    print(f"Project: {manager.project}")
    
    # List existing sessions
    print("\nExisting sessions:")
    for info in manager.list_sessions(limit=5):
        print(f"  - {info.title} [{info.id}]")
    
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        print("\nTesting session operations...")
        
        # Create session
        session = manager.create_session(title="API Security Test")
        print(f"Created session: {session.info.id}")
        
        # Add credential
        cred = session.add_credential({
            'label': 'admin-user',
            'headers': {'Authorization': 'Bearer eyJtest...'}
        })
        print(f"Added credential: {cred.id}")
        
        # Add request
        req = session.add_request({
            'method': 'GET',
            'normalized_path': '/api/users/{id}',
            'raw_request': 'GET /api/users/123 HTTP/1.1\nHost: example.com',
            'credential_id': cred.id
        })
        print(f"Added request: {req.id}")
        
        # Add vulnerability
        result = session.add_vulnerability({
            'title': 'IDOR in User Profile',
            'severity': 'high',
            'endpoint': 'GET /api/users/{id}',
            'attack_vector': 'path_parameter',
            'cwe_id': 'CWE-639'
        })
        print(f"Added vulnerability: {result}")
        
        # Get context
        context = session.get_context_for_agent()
        print(f"\nSession context:\n{context}")
