"""Credential reference handling and secret redaction."""

from __future__ import annotations

import os
import re
import copy
from dataclasses import dataclass

_VALID_TYPES = {"bearer_env", "cookie_env", "header_env"}

# ponytail: JWT regex is intentionally simple (eyJ + base64 chars, 20+ total).
# Covers standard JWTs; exotic encodings would need a real token parser.
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]{2,}")


@dataclass
class CredentialRef:
    id: str
    credential_type: str
    env_var: str
    role: str = ""
    header_name: str = ""

    def __post_init__(self):
        if self.credential_type not in _VALID_TYPES:
            raise ValueError(f"credential_type must be one of {_VALID_TYPES}")


class CredentialStore:
    def __init__(self):
        self._refs: dict[str, CredentialRef] = {}

    def add(self, ref: CredentialRef):
        self._refs[ref.id] = ref

    def get(self, credential_id: str) -> CredentialRef | None:
        return self._refs.get(credential_id)

    def resolve_headers(self, credential_id: str) -> dict:
        ref = self._refs[credential_id]
        value = os.environ.get(ref.env_var)
        if value is None:
            raise RuntimeError(f"Environment variable {ref.env_var} is not set")
        if ref.credential_type == "bearer_env":
            return {"Authorization": f"Bearer {value}"}
        if ref.credential_type == "cookie_env":
            return {"Cookie": value}
        # header_env
        name = ref.header_name or "X-Custom-Header"
        return {name: value}

    def list_ids(self) -> list[str]:
        return list(self._refs.keys())


def redact_secrets(text: str, credential_store: CredentialStore) -> str:
    for cid in credential_store.list_ids():
        ref = credential_store.get(cid)
        value = os.environ.get(ref.env_var)
        if value:
            text = text.replace(value, f"[REDACTED:{cid}]")
    text = _JWT_RE.sub("[REDACTED:jwt]", text)
    return text


def redact_dict(d: dict, credential_store: CredentialStore) -> dict:
    out = copy.deepcopy(d)
    _redact_recursive(out, credential_store)
    return out


def _redact_recursive(obj, store: CredentialStore):
    if isinstance(obj, dict):
        for k in obj:
            if isinstance(obj[k], str):
                obj[k] = redact_secrets(obj[k], store)
            else:
                _redact_recursive(obj[k], store)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str):
                obj[i] = redact_secrets(v, store)
            else:
                _redact_recursive(v, store)
