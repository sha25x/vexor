#!/usr/bin/env python3
"""
Web Session Context - Stores discovered application architecture.

Ported from ***REMOVED***'s web session management:
- Credentials: Auth tokens with claims (JWT analysis)
- Roles: User roles and hierarchy
- Objects: Data entities and their fields
- Functions: Endpoint-to-function mappings
- Vulnerabilities: Reported findings with deduplication

Usage:
    session = WebSession("session-123")
    
    # Add discovered credential
    session.add_credential("admin-jwt", {"Authorization": "Bearer ..."}, claims={"role": "admin"})
    
    # Add discovered object
    session.add_object("User", fields=["id", "email", "role"], sensitive_fields=["role"])
    
    # Add vulnerability
    session.add_vulnerability(severity="high", title="IDOR in /api/users", ...)
    
    # Get context for agents
    context = session.get_context()
"""

import json
import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional, List, Dict, Any, Set
from pathlib import Path


@dataclass
class Credential:
    """Authentication credential with claims."""
    id: str
    label: str
    headers: Dict[str, str]
    claims: Dict[str, Any] = field(default_factory=dict)
    role_id: Optional[str] = None
    container_id: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "headers": {k: v[:50] + "..." if len(v) > 50 else v for k, v in self.headers.items()},
            "claims": self.claims,
            "role_id": self.role_id,
        }


@dataclass
class Role:
    """User role with hierarchy level."""
    id: str
    name: str
    level: int = 0  # Higher = more privileged
    permissions: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "name": self.name, "level": self.level}


@dataclass
class WebObject:
    """Data entity discovered in the application."""
    id: str
    name: str
    fields: List[str] = field(default_factory=list)
    sensitive_fields: List[str] = field(default_factory=list)
    id_fields: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "fields": self.fields,
            "sensitive_fields": self.sensitive_fields,
            "id_fields": self.id_fields,
        }


@dataclass
class ObjectValue:
    """Discovered value for an object field."""
    object_id: str
    field_name: str
    value: str
    credential_id: str
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "object_id": self.object_id,
            "field": self.field_name,
            "value": self.value,
            "credential_id": self.credential_id,
        }


@dataclass
class WebFunction:
    """Endpoint-to-function mapping."""
    id: str
    name: str
    method: str
    path: str
    action_type: str  # create, read, update, delete, search, auth, other
    role_id: Optional[str] = None
    objects: List[str] = field(default_factory=list)
    request_id: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "method": self.method,
            "path": self.path,
            "action_type": self.action_type,
            "role_id": self.role_id,
            "objects": self.objects,
        }


@dataclass
class Vulnerability:
    """Reported vulnerability finding."""
    id: str
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    endpoint: str
    attack_vector: str  # path_parameter, query_param, request_body, header, cookie, other
    evidence: str
    payload: str = ""
    cwe_id: str = ""
    steps_to_reproduce: str = ""
    business_impact: str = ""
    recommendation: str = ""
    poc: str = ""
    status: str = "open"  # open, fixed, ignored
    created_at: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "endpoint": self.endpoint,
            "attack_vector": self.attack_vector,
            "cwe_id": self.cwe_id,
            "status": self.status,
        }
    
    def to_full_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "endpoint": self.endpoint,
            "attack_vector": self.attack_vector,
            "evidence": self.evidence,
            "payload": self.payload,
            "cwe_id": self.cwe_id,
            "steps_to_reproduce": self.steps_to_reproduce,
            "business_impact": self.business_impact,
            "recommendation": self.recommendation,
            "poc": self.poc,
            "status": self.status,
        }


@dataclass
class Request:
    """Captured HTTP request."""
    id: str
    method: str
    path: str
    normalized_path: str
    raw_request: str
    headers: Dict[str, str]
    body: Optional[str] = None
    credential_id: Optional[str] = None
    response_status: Optional[int] = None
    response_headers: Optional[Dict[str, str]] = None
    response_body: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "method": self.method,
            "path": self.normalized_path,
            "status": self.response_status,
        }


class WebSession:
    """
    Web application session context.
    
    Stores all discovered information about the target application:
    - Credentials and their claims
    - Roles and hierarchy
    - Objects (data entities)
    - Functions (endpoints)
    - Vulnerabilities
    """
    
    def __init__(self, session_id: str, storage_path: Optional[Path] = None):
        self.session_id = session_id
        self.storage_path = storage_path
        
        self.credentials: Dict[str, Credential] = {}
        self.roles: Dict[str, Role] = {}
        self.objects: Dict[str, WebObject] = {}
        self.object_values: List[ObjectValue] = []
        self.functions: Dict[str, WebFunction] = {}
        self.vulnerabilities: Dict[str, Vulnerability] = {}
        self.requests: Dict[str, Request] = {}
        
        # Deduplication tracking
        self._vuln_hashes: Set[str] = set()
        
        # Load from storage if exists
        if storage_path and storage_path.exists():
            self._load()
    
    def _generate_id(self, prefix: str) -> str:
        """Generate unique ID."""
        import uuid
        return f"{prefix}_{uuid.uuid4().hex[:8]}"
    
    def _vuln_hash(self, title: str, endpoint: str, attack_vector: str) -> str:
        """Generate hash for vulnerability deduplication."""
        key = f"{title}|{endpoint}|{attack_vector}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]
    
    # ========================================================================
    # Credentials
    # ========================================================================
    
    def add_credential(
        self,
        label: str,
        headers: Dict[str, str],
        claims: Dict[str, Any] = None,
        role_id: str = None
    ) -> Credential:
        """Add or update a credential."""
        cred_id = self._generate_id("cred")
        
        # Check if credential with same label exists
        for existing in self.credentials.values():
            if existing.label == label:
                # Update existing
                existing.headers = headers
                if claims:
                    existing.claims.update(claims)
                if role_id:
                    existing.role_id = role_id
                return existing
        
        cred = Credential(
            id=cred_id,
            label=label,
            headers=headers,
            claims=claims or {},
            role_id=role_id,
        )
        self.credentials[cred_id] = cred
        return cred
    
    def update_credential_claims(self, cred_id: str, claims: Dict[str, Any]):
        """Update claims for a credential."""
        if cred_id in self.credentials:
            self.credentials[cred_id].claims.update(claims)
    
    def get_credential(self, cred_id: str) -> Optional[Credential]:
        return self.credentials.get(cred_id)
    
    # ========================================================================
    # Roles
    # ========================================================================
    
    def add_role(self, name: str, level: int = 0, permissions: List[str] = None) -> Role:
        """Add or update a role."""
        # Check if role exists
        for existing in self.roles.values():
            if existing.name == name:
                existing.level = level
                if permissions:
                    existing.permissions = permissions
                return existing
        
        role_id = self._generate_id("role")
        role = Role(id=role_id, name=name, level=level, permissions=permissions or [])
        self.roles[role_id] = role
        return role
    
    def get_role(self, role_id: str) -> Optional[Role]:
        return self.roles.get(role_id)
    
    # ========================================================================
    # Objects
    # ========================================================================
    
    def add_object(
        self,
        name: str,
        fields: List[str] = None,
        sensitive_fields: List[str] = None,
        id_fields: List[str] = None
    ) -> WebObject:
        """Add or update an object."""
        # Check if object exists
        for existing in self.objects.values():
            if existing.name == name:
                if fields:
                    existing.fields = list(set(existing.fields + fields))
                if sensitive_fields:
                    existing.sensitive_fields = list(set(existing.sensitive_fields + sensitive_fields))
                if id_fields:
                    existing.id_fields = list(set(existing.id_fields + id_fields))
                return existing
        
        obj_id = self._generate_id("obj")
        obj = WebObject(
            id=obj_id,
            name=name,
            fields=fields or [],
            sensitive_fields=sensitive_fields or [],
            id_fields=id_fields or [],
        )
        self.objects[obj_id] = obj
        return obj
    
    def add_object_value(self, object_name: str, field_name: str, value: str, credential_id: str):
        """Add a discovered value for an object field."""
        # Find object
        obj = None
        for o in self.objects.values():
            if o.name == object_name:
                obj = o
                break
        
        if not obj:
            obj = self.add_object(object_name, fields=[field_name])
        
        # Check if value already exists
        for existing in self.object_values:
            if (existing.object_id == obj.id and 
                existing.field_name == field_name and 
                existing.value == value):
                return
        
        self.object_values.append(ObjectValue(
            object_id=obj.id,
            field_name=field_name,
            value=value,
            credential_id=credential_id,
        ))
    
    # ========================================================================
    # Functions
    # ========================================================================
    
    def add_function(
        self,
        name: str,
        method: str,
        path: str,
        action_type: str,
        role_id: str = None,
        objects: List[str] = None
    ) -> WebFunction:
        """Add or update a function."""
        # Check if function exists
        for existing in self.functions.values():
            if existing.method == method and existing.path == path:
                if name:
                    existing.name = name
                if action_type:
                    existing.action_type = action_type
                if role_id:
                    existing.role_id = role_id
                if objects:
                    existing.objects = list(set(existing.objects + objects))
                return existing
        
        func_id = self._generate_id("func")
        func = WebFunction(
            id=func_id,
            name=name,
            method=method,
            path=path,
            action_type=action_type,
            role_id=role_id,
            objects=objects or [],
        )
        self.functions[func_id] = func
        return func
    
    # ========================================================================
    # Vulnerabilities
    # ========================================================================
    
    def add_vulnerability(
        self,
        severity: str,
        title: str,
        description: str,
        endpoint: str,
        attack_vector: str,
        evidence: str,
        payload: str = "",
        cwe_id: str = "",
        steps_to_reproduce: str = "",
        business_impact: str = "",
        recommendation: str = "",
        poc: str = "",
    ) -> tuple[Optional[Vulnerability], bool]:
        """
        Add a vulnerability. Returns (vulnerability, is_duplicate).
        
        Returns None if duplicate.
        """
        # Check for duplicates
        vuln_hash = self._vuln_hash(title, endpoint, attack_vector)
        if vuln_hash in self._vuln_hashes:
            # Find existing
            for v in self.vulnerabilities.values():
                if self._vuln_hash(v.title, v.endpoint, v.attack_vector) == vuln_hash:
                    return None, True
            return None, True
        
        vuln_id = self._generate_id("vuln")
        vuln = Vulnerability(
            id=vuln_id,
            severity=severity.lower(),
            title=title,
            description=description,
            endpoint=endpoint,
            attack_vector=attack_vector,
            evidence=evidence,
            payload=payload,
            cwe_id=cwe_id,
            steps_to_reproduce=steps_to_reproduce,
            business_impact=business_impact,
            recommendation=recommendation,
            poc=poc,
        )
        
        self.vulnerabilities[vuln_id] = vuln
        self._vuln_hashes.add(vuln_hash)
        
        return vuln, False
    
    def get_vulnerabilities(self, severity: str = None, status: str = None) -> List[Vulnerability]:
        """Get vulnerabilities with optional filtering."""
        result = list(self.vulnerabilities.values())
        
        if severity:
            result = [v for v in result if v.severity == severity.lower()]
        if status:
            result = [v for v in result if v.status == status.lower()]
        
        return result
    
    # ========================================================================
    # Requests
    # ========================================================================
    
    def add_request(
        self,
        method: str,
        path: str,
        raw_request: str,
        headers: Dict[str, str],
        body: str = None,
        credential_id: str = None,
        response_status: int = None,
        response_headers: Dict[str, str] = None,
        response_body: str = None,
    ) -> Request:
        """Add a captured request."""
        req_id = self._generate_id("req")
        
        # Normalize path (extract path template)
        normalized = self._normalize_path(path)
        
        req = Request(
            id=req_id,
            method=method.upper(),
            path=path,
            normalized_path=normalized,
            raw_request=raw_request,
            headers=headers,
            body=body,
            credential_id=credential_id,
            response_status=response_status,
            response_headers=response_headers,
            response_body=response_body,
        )
        
        self.requests[req_id] = req
        return req
    
    def _normalize_path(self, path: str) -> str:
        """Normalize path by replacing IDs with placeholders."""
        import re
        # Replace UUIDs
        normalized = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{uuid}',
            path,
            flags=re.IGNORECASE
        )
        # Replace numeric IDs
        normalized = re.sub(r'/\d+(?=/|$|\?)', '/{id}', normalized)
        return normalized
    
    # ========================================================================
    # Context
    # ========================================================================
    
    def get_context(
        self,
        include: List[str] = None
    ) -> Dict[str, Any]:
        """
        Get session context for agents.
        
        Args:
            include: Sections to include. Default: credentials, roles, objects, functions, vulnerabilities
        """
        if include is None:
            include = ["credentials", "roles", "objects", "functions", "vulnerabilities"]
        
        context = {}
        
        if "credentials" in include:
            context["credentials"] = {
                "count": len(self.credentials),
                "items": [c.to_dict() for c in self.credentials.values()],
            }
        
        if "roles" in include:
            context["roles"] = {
                "count": len(self.roles),
                "items": [r.to_dict() for r in self.roles.values()],
            }
        
        if "objects" in include:
            context["objects"] = {
                "count": len(self.objects),
                "items": [
                    {
                        **o.to_dict(),
                        "discovered_values": [
                            v.to_dict() for v in self.object_values if v.object_id == o.id
                        ]
                    }
                    for o in self.objects.values()
                ],
            }
        
        if "functions" in include:
            context["functions"] = {
                "count": len(self.functions),
                "items": [f.to_dict() for f in self.functions.values()],
            }
        
        if "vulnerabilities" in include:
            vulns = list(self.vulnerabilities.values())[-30:]  # Last 30
            context["vulnerabilities"] = {
                "count": len(self.vulnerabilities),
                "items": [v.to_dict() for v in vulns],
            }
        
        if "requests" in include:
            context["requests"] = {
                "count": len(self.requests),
                "items": [r.to_dict() for r in self.requests.values()],
            }
        
        # Summary
        context["summary"] = {
            "total_credentials": len(self.credentials),
            "total_roles": len(self.roles),
            "total_objects": len(self.objects),
            "total_functions": len(self.functions),
            "total_vulnerabilities": len(self.vulnerabilities),
            "total_requests": len(self.requests),
        }
        
        return context
    
    def get_context_string(self) -> str:
        """Get context as formatted string for LLM prompts."""
        ctx = self.get_context()
        
        lines = ["## Web Session Context", ""]
        
        # Credentials
        lines.append(f"### Credentials ({ctx['credentials']['count']})")
        for c in ctx['credentials']['items']:
            claims = ", ".join(f"{k}={v}" for k, v in c.get('claims', {}).items())
            lines.append(f"- {c['label']} (role: {c.get('role_id', 'unknown')})")
            if claims:
                lines.append(f"  Claims: {claims}")
        lines.append("")
        
        # Roles
        lines.append(f"### Roles ({ctx['roles']['count']})")
        for r in ctx['roles']['items']:
            lines.append(f"- {r['name']} (level: {r['level']})")
        lines.append("")
        
        # Objects
        lines.append(f"### Objects ({ctx['objects']['count']})")
        for o in ctx['objects']['items']:
            fields = ", ".join(o['fields'][:5])
            if len(o['fields']) > 5:
                fields += f", ... (+{len(o['fields'])-5})"
            lines.append(f"- {o['name']}: {fields}")
            if o['sensitive_fields']:
                lines.append(f"  Sensitive: {', '.join(o['sensitive_fields'])}")
        lines.append("")
        
        # Vulnerabilities
        lines.append(f"### Vulnerabilities ({ctx['vulnerabilities']['count']})")
        for v in ctx['vulnerabilities']['items']:
            lines.append(f"- [{v['severity'].upper()}] {v['title']} at {v['endpoint']}")
        lines.append("")
        
        return "\n".join(lines)
    
    # ========================================================================
    # Persistence
    # ========================================================================
    
    def _save(self):
        """Save session to storage."""
        if not self.storage_path:
            return
        
        data = {
            "session_id": self.session_id,
            "credentials": {k: asdict(v) for k, v in self.credentials.items()},
            "roles": {k: asdict(v) for k, v in self.roles.items()},
            "objects": {k: asdict(v) for k, v in self.objects.items()},
            "object_values": [asdict(v) for v in self.object_values],
            "functions": {k: asdict(v) for k, v in self.functions.items()},
            "vulnerabilities": {k: asdict(v) for k, v in self.vulnerabilities.items()},
        }
        
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.storage_path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    
    def _load(self):
        """Load session from storage."""
        if not self.storage_path or not self.storage_path.exists():
            return
        
        with open(self.storage_path) as f:
            data = json.load(f)
        
        # Restore credentials
        for k, v in data.get("credentials", {}).items():
            self.credentials[k] = Credential(**{
                **v,
                "created_at": datetime.fromisoformat(v["created_at"]) if isinstance(v.get("created_at"), str) else datetime.now()
            })
        
        # Restore roles
        for k, v in data.get("roles", {}).items():
            self.roles[k] = Role(**v)
        
        # Restore objects
        for k, v in data.get("objects", {}).items():
            self.objects[k] = WebObject(**v)
        
        # Restore object values
        for v in data.get("object_values", []):
            self.object_values.append(ObjectValue(**v))
        
        # Restore functions
        for k, v in data.get("functions", {}).items():
            self.functions[k] = WebFunction(**v)
        
        # Restore vulnerabilities
        for k, v in data.get("vulnerabilities", {}).items():
            vuln = Vulnerability(**{
                **v,
                "created_at": datetime.fromisoformat(v["created_at"]) if isinstance(v.get("created_at"), str) else datetime.now()
            })
            self.vulnerabilities[k] = vuln
            self._vuln_hashes.add(self._vuln_hash(vuln.title, vuln.endpoint, vuln.attack_vector))
