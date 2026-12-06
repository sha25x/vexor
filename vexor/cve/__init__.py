"""Vexor CVE — internal library for NVD/EPSS lookups.

Replaces the external cve-mcp dependency. Calls NVD API v2 directly so the
server can look up CVEs when it discovers versioned technology, without nagging
the host to do it.
"""
from .nvd import lookup, lookup_many

__all__ = ["lookup", "lookup_many"]
