#!/usr/bin/env python3
"""
Memory Module - ***REMOVED*** Integration for Persistent Context

Provides semantic search and persistent memory storage using ***REMOVED***
This enables S-Bot to carry forward conversation context across sessions.

Usage:
    memory = ***REMOVED***("/path/to/palace", project="myapp")
    
    # Store conversation
    memory.store_conversation("user", "What attack chains do you see?")
    memory.store_conversation("assistant", "I found 3 attack chains...")
    
    # Store findings
    memory.store_findings(findings_list)
    
    # Semantic search across all stored content
    results = memory.search("JWT bypass attack")
    
    # Get context for Vexor
    context = memory.get_context_for_vexor()
"""

import json
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Union

# ***REMOVED*** imports
try:
    from ***REMOVED*** import get_collection, PalaceRef
    from ***REMOVED*** import add_drawer
    from ***REMOVED*** import search_memories
    ***REMOVED*** = True
except ImportError:
    ***REMOVED*** = False
    print("Warning: ***REMOVED*** not installed. Using fallback file-based memory.")


# ============================================================================
# ***REMOVED*** Memory
# ============================================================================

class ***REMOVED***:
    """
    Memory layer using ***REMOVED*** for semantic search and persistence.
    
    Structure:
    - palace_path/
      - wings/<project>/
        - rooms/
          - conversations/  (chat history)
          - findings/       (SAST findings from ***REMOVED***)
          - chains/         (discovered attack chains)
          - scan_results/   (DAST findings from pentests)
          - insights/       (extracted knowledge)
    """
    
    ROOMS = ["conversations", "findings", "chains", "scan_results", "insights"]
    
    def __init__(self, palace_path: Union[str, Path], project: str = "default"):
        self.palace_path = Path(palace_path)
        self.project = project
        self.wing = project  # ***REMOVED*** terminology
        
        # Session tracking
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # In-memory caches (for fast access within session)
        self.conversation: List[Dict[str, str]] = []
        self.findings: List[Dict[str, Any]] = []
        self.chains: List[Dict[str, Any]] = []
        self.context_window: List[str] = []
        
        # Initialize palace
        self._init_palace()
        
        # Load from palace
        self._load_state()
    
    def _init_palace(self):
        """Initialize the ***REMOVED*** collection."""
        if not ***REMOVED***:
            # Fallback: create directory structure
            for room in self.ROOMS:
                (self.palace_path / "wings" / self.project / "rooms" / room).mkdir(
                    parents=True, exist_ok=True
                )
            return
        
        # Ensure palace directory exists
        self.palace_path.mkdir(parents=True, exist_ok=True)
        
        # Get or create collection
        try:
            self._collection = get_collection(
                str(self.palace_path),
                collection_name="vexor_security",
                create=True
            )
        except Exception as e:
            print(f"Warning: Could not initialize ***REMOVED***: {e}")
            self._collection = None
    
    def _load_state(self):
        """Load findings and chains from palace/files."""
        # Try to load from JSON files (backward compatible)
        findings_file = self.palace_path / "wings" / self.project / "rooms" / "findings" / "current.json"
        if findings_file.exists():
            try:
                with open(findings_file) as f:
                    self.findings = json.load(f)
            except Exception:
                pass
        
        chains_file = self.palace_path / "wings" / self.project / "rooms" / "chains" / "discovered.json"
        if chains_file.exists():
            try:
                with open(chains_file) as f:
                    self.chains = json.load(f)
            except Exception:
                pass
    
    # ========================================================================
    # Store Methods
    # ========================================================================
    
    def store_conversation(self, role: str, content: str):
        """Store a conversation message."""
        msg = {
            "role": role,
            "content": content,
            "timestamp": datetime.now().isoformat(),
            "session_id": self.session_id
        }
        self.conversation.append(msg)
        
        # Update rolling context window
        self._update_context_window()
        
        # Store in ***REMOVED*** for semantic search
        if ***REMOVED*** and self._collection:
            try:
                drawer_content = f"[{role.upper()}] {content}"
                add_drawer(
                    collection=self._collection,
                    wing=self.wing,
                    room="conversations",
                    content=drawer_content,
                    source_file=f"session_{self.session_id}.txt",
                    chunk_index=len(self.conversation),
                    agent="vexor"
                )
            except Exception as e:
                pass  # Silently fail, we still have in-memory
        
        # Also save to JSON file (backup/compatibility)
        self._save_conversation_file()
    
    def store_findings(self, findings: List[Dict[str, Any]]):
        """Store SAST findings from ***REMOVED*** with full semantic indexing."""
        self.findings = findings
        
        # Save to JSON file
        findings_dir = self.palace_path / "wings" / self.project / "rooms" / "findings"
        findings_dir.mkdir(parents=True, exist_ok=True)
        
        with open(findings_dir / "current.json", 'w') as f:
            json.dump(findings, f, indent=2)
        
        # Index ALL findings in ***REMOVED*** for semantic search
        if ***REMOVED*** and self._collection:
            print(f"Indexing {len(findings)} findings for semantic search...")
            indexed = 0
            for i, finding in enumerate(findings):
                try:
                    content = self._format_finding_for_embedding(finding, i + 1)
                    add_drawer(
                        collection=self._collection,
                        wing=self.wing,
                        room="findings",
                        content=content,
                        source_file=f"finding_F{i+1:03d}.json",
                        chunk_index=i,
                        agent="vexor"
                    )
                    indexed += 1
                except Exception:
                    pass
            print(f"Indexed {indexed}/{len(findings)} findings")
    
    def _format_finding_for_embedding(self, finding: Dict, index: int) -> str:
        """
        Format a finding for embedding storage.
        
        Creates a rich text representation that captures all searchable aspects:
        - Vulnerability type and severity
        - File location and code context
        - Entry points and taint flow
        - Description and remediation
        """
        parts = [f"FINDING F{index:03d}"]
        
        # Core info
        sev = finding.get('severity', 'Unknown')
        vuln = finding.get('vuln_id_from_tool', '') or finding.get('title', 'unknown')
        parts.append(f"Severity: {sev}")
        parts.append(f"Type: {vuln}")
        
        # CWE
        cwe = finding.get('cwe', '')
        if cwe:
            parts.append(f"CWE: CWE-{cwe}")
        
        # Location
        file_path = finding.get('file_path') or finding.get('sast_source_file_path', '')
        line = finding.get('line') or finding.get('sast_source_line', '')
        if file_path:
            parts.append(f"File: {file_path}:{line}")
        
        # Sink (vulnerable function)
        sink = finding.get('sast_sink_object', '')
        if sink:
            parts.append(f"Sink: {sink}")
        
        # Entry point (crucial for attack chains)
        entry = finding.get('entry_point', '')
        if entry:
            parts.append(f"Entry Point: {entry}")
        
        # HTTP endpoint
        endpoint = finding.get('endpoint', '')
        method = finding.get('http_method', '')
        if endpoint:
            parts.append(f"HTTP Endpoint: {method} {endpoint}" if method else f"Endpoint: {endpoint}")
        
        # Exploitability
        exploit = finding.get('exploitability_type', '')
        if exploit:
            parts.append(f"Exploitability: {exploit}")
        
        # Taint chain (data flow)
        taint = finding.get('taint_chain_details', '')
        if taint:
            parts.append(f"Taint Flow: {taint[:300]}")
        
        # Description
        desc = finding.get('description', '')
        if desc:
            parts.append(f"Description: {desc[:400]}")
        
        # POC
        poc = finding.get('proof_of_concept', '')
        if poc:
            parts.append(f"POC: {poc[:200]}")
        
        return "\n".join(parts)
    
    def store_chain(self, chain: Dict[str, Any]):
        """Store a discovered attack chain."""
        chain['discovered_at'] = datetime.now().isoformat()
        chain['session_id'] = self.session_id
        self.chains.append(chain)
        
        # Save to JSON file
        chains_dir = self.palace_path / "wings" / self.project / "rooms" / "chains"
        chains_dir.mkdir(parents=True, exist_ok=True)
        
        with open(chains_dir / "discovered.json", 'w') as f:
            json.dump(self.chains, f, indent=2)
        
        # Index in ***REMOVED***
        if ***REMOVED*** and self._collection:
            try:
                content = self._format_chain_for_storage(chain)
                add_drawer(
                    collection=self._collection,
                    wing=self.wing,
                    room="chains",
                    content=content,
                    source_file=f"chains_{datetime.now().strftime('%Y%m%d')}.txt",
                    chunk_index=len(self.chains),
                    agent="vexor"
                )
            except Exception:
                pass
    
    def store_scan_result(self, result: Dict[str, Any]):
        """Store a DAST scan result."""
        # Save to file
        scan_dir = self.palace_path / "wings" / self.project / "rooms" / "scan_results"
        scan_dir.mkdir(parents=True, exist_ok=True)
        
        result_id = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()[:8]
        with open(scan_dir / f"result_{result_id}.json", 'w') as f:
            json.dump(result, f, indent=2)
        
        # Index in ***REMOVED***
        if ***REMOVED*** and self._collection:
            try:
                content = f"""SCAN RESULT: {result.get('title', 'Unknown')}
Severity: {result.get('severity', 'Unknown')}
Endpoint: {result.get('endpoint', 'Unknown')}
Evidence: {result.get('evidence', '')}
"""
                add_drawer(
                    collection=self._collection,
                    wing=self.wing,
                    room="scan_results",
                    content=content,
                    source_file=f"scan_{self.session_id}.txt",
                    chunk_index=0,
                    agent="vexor"
                )
            except Exception:
                pass
    
    # ========================================================================
    # Search Methods
    # ========================================================================
    
    def search(self, query: str, n_results: int = 10, room: str = None) -> List[Dict[str, Any]]:
        """
        Semantic search across all stored content.
        
        This is the key feature - enables S-Bot to find relevant past
        conversations, findings, and chains based on meaning, not just keywords.
        
        Args:
            query: Search query
            n_results: Max results to return
            room: Optional filter - "findings", "chains", "conversations"
        """
        results = []
        
        if ***REMOVED***:
            try:
                # Search using ***REMOVED*** semantic search
                response = search_memories(
                    query=query,
                    palace_path=str(self.palace_path),
                    wing=self.wing,
                    room=room,  # Can filter to specific room
                    n_results=n_results
                )
                
                if response.get("status") == "ok":
                    for hit in response.get("results", []):
                        results.append({
                            "type": hit.get("room", "unknown"),
                            "content": hit.get("content", ""),
                            "source": hit.get("source_file", ""),
                            "distance": hit.get("distance", 1.0),
                            "relevance": 1.0 - hit.get("distance", 1.0),
                        })
            except Exception as e:
                pass  # Fall through to keyword search
        
        # Fallback: keyword search in memory
        if not results:
            results = self._keyword_search(query, room=room)
        
        return results
    
    def search_findings(self, query: str, n_results: int = 20) -> List[Dict[str, Any]]:
        """
        Search findings using semantic similarity.
        
        Returns the actual finding dicts, not just content strings.
        """
        search_results = self.search(query, n_results=n_results, room="findings")
        
        # Map back to actual finding objects
        matched_findings = []
        for result in search_results:
            source = result.get('source', '')
            # Extract finding index from source file name (finding_F001.json -> 0)
            if 'finding_F' in source:
                try:
                    idx = int(source.split('F')[1].split('.')[0]) - 1
                    if 0 <= idx < len(self.findings):
                        finding = self.findings[idx].copy()
                        finding['_relevance'] = result.get('relevance', 0)
                        finding['_search_rank'] = len(matched_findings) + 1
                        matched_findings.append(finding)
                except (ValueError, IndexError):
                    pass
        
        return matched_findings
    
    def _keyword_search(self, query: str, room: str = None) -> List[Dict[str, Any]]:
        """Simple keyword search fallback with flexible matching."""
        results = []
        # Normalize query - handle underscores, spaces, case
        query_terms = query.lower().replace('_', ' ').split()
        
        # Search findings
        if room is None or room == "findings":
            for i, f in enumerate(self.findings):
                finding_text = json.dumps(f).lower().replace('_', ' ')
                # Check if ALL query terms appear somewhere in the finding
                if all(term in finding_text for term in query_terms):
                    results.append({
                        "type": "finding",
                        "content": self._format_finding_for_embedding(f, i + 1),
                        "source": f"finding_F{i+1:03d}.json",
                        "relevance": 0.7,
                    })
        
        # Search chains
        if room is None or room == "chains":
            for c in self.chains:
                chain_text = json.dumps(c).lower().replace('_', ' ')
                if all(term in chain_text for term in query_terms):
                    results.append({
                        "type": "chain",
                        "content": self._format_chain_for_storage(c),
                        "source": "chains",
                        "relevance": 0.7,
                    })
        
        # Search conversations
        if room is None or room == "conversations":
            for msg in self.conversation:
                msg_text = msg.get('content', '').lower()
                if all(term in msg_text for term in query_terms):
                    results.append({
                        "type": "conversation",
                        "content": f"[{msg['role']}] {msg['content']}",
                        "source": f"session_{self.session_id}",
                        "relevance": 0.6,
                    })
        
        return results[:30]
    
    # ========================================================================
    # Context Building
    # ========================================================================
    
    def get_context_for_vexor(self, max_tokens: int = 4000) -> str:
        """
        Build comprehensive context string for Vexor.
        
        This is injected into every S-Bot prompt to maintain conversation
        continuity and enable it to reference past analysis.
        """
        parts = []
        char_count = 0
        max_chars = max_tokens * 4  # Rough token-to-char estimate
        
        # 1. Findings summary (most important)
        if self.findings:
            findings_summary = self._summarize_findings()
            if char_count + len(findings_summary) < max_chars:
                parts.append(f"## Loaded SAST Findings ({len(self.findings)} total)\n{findings_summary}")
                char_count += len(findings_summary)
        
        # 2. Discovered attack chains
        if self.chains:
            chains_summary = self._summarize_chains()
            if char_count + len(chains_summary) < max_chars:
                parts.append(f"## Previously Discovered Attack Chains\n{chains_summary}")
                char_count += len(chains_summary)
        
        # 3. Recent conversation context
        if self.context_window:
            conv_context = "\n".join(self.context_window)
            if char_count + len(conv_context) < max_chars:
                parts.append(f"## Recent Conversation\n{conv_context}")
                char_count += len(conv_context)
        
        # 4. Search for relevant past context (semantic)
        # This is where ***REMOVED*** shines - find related past discussions
        if len(self.conversation) > 0:
            last_query = self.conversation[-1].get('content', '')[:200]
            if last_query and ***REMOVED***:
                try:
                    related = self.search(last_query, n_results=3)
                    if related:
                        related_content = "\n".join([
                            f"- {r['content'][:200]}" for r in related
                            if r.get('content') and r['type'] != 'conversation'
                        ])
                        if related_content and char_count + len(related_content) < max_chars:
                            parts.append(f"## Related Past Analysis\n{related_content}")
                except Exception:
                    pass
        
        return "\n\n".join(parts) if parts else ""
    
    def _update_context_window(self):
        """Maintain a rolling window of recent conversation."""
        recent = self.conversation[-10:]  # Last 10 messages
        self.context_window = [
            f"[{m['role'].upper()}]: {m['content'][:500]}"
            for m in recent
        ]
    
    # ========================================================================
    # Formatting Helpers
    # ========================================================================
    
    def _summarize_findings(self) -> str:
        """Create a detailed summary of findings."""
        lines = []
        
        for i, f in enumerate(self.findings[:20], 1):
            file_path = f.get('file_path') or f.get('sast_source_file_path', 'unknown')
            line = f.get('line') or f.get('sast_source_line', '?')
            sev = f.get('severity', 'Unknown')
            vuln_type = f.get('vuln_id_from_tool', '') or f.get('title', 'unknown')
            cwe = f.get('cwe', '')
            
            cwe_str = f" (CWE-{cwe})" if cwe else ""
            lines.append(f"[F{i:02d}] {sev} - {vuln_type}{cwe_str}")
            lines.append(f"  File: {file_path}:{line}")
            lines.append("")
        
        if len(self.findings) > 20:
            lines.append(f"... and {len(self.findings) - 20} more findings")
        
        return "\n".join(lines)
    
    def _summarize_chains(self) -> str:
        """Create a summary of discovered chains."""
        lines = []
        for i, chain in enumerate(self.chains[-5:], 1):
            name = chain.get('name', f'Chain {i}')
            findings = chain.get('findings', [])
            severity = chain.get('severity', 'Unknown')
            lines.append(f"- [{severity}] {name}: {' → '.join(findings)}")
        return "\n".join(lines)
    
    def _format_finding_for_storage(self, finding: Dict) -> str:
        """Format a finding for ***REMOVED*** storage."""
        file_path = finding.get('file_path') or finding.get('sast_source_file_path', 'unknown')
        line = finding.get('line') or finding.get('sast_source_line', '?')
        sev = finding.get('severity', 'Unknown')
        vuln_type = finding.get('vuln_id_from_tool', '') or finding.get('title', 'unknown')
        desc = (finding.get('description', '') or '')[:300]
        cwe = finding.get('cwe', '')
        
        return f"""FINDING: {vuln_type}
Severity: {sev}
CWE: {cwe or 'N/A'}
File: {file_path}:{line}
Description: {desc}
"""
    
    def _format_chain_for_storage(self, chain: Dict) -> str:
        """Format an attack chain for ***REMOVED*** storage."""
        name = chain.get('name', 'Unnamed Chain')
        findings = chain.get('findings', [])
        severity = chain.get('severity', 'Unknown')
        impact = chain.get('impact', '')
        flow = chain.get('attack_flow', [])
        
        return f"""ATTACK CHAIN: {name}
Severity: {severity}
Findings: {' → '.join(findings)}
Impact: {impact}
Flow: {' | '.join(flow) if flow else 'N/A'}
"""
    
    def _save_conversation_file(self):
        """Save conversation to JSON file."""
        conv_dir = self.palace_path / "wings" / self.project / "rooms" / "conversations"
        conv_dir.mkdir(parents=True, exist_ok=True)
        
        with open(conv_dir / f"{self.session_id}.json", 'w') as f:
            json.dump(self.conversation, f, indent=2)
    
    # ========================================================================
    # Clear / Reset
    # ========================================================================
    
    def clear_conversation(self):
        """Clear conversation history (keep findings)."""
        self.conversation = []
        self.context_window = []
    
    def clear_all(self):
        """Clear all memory for this project."""
        self.conversation = []
        self.context_window = []
        self.findings = []
        self.chains = []
        
        # Clear files
        project_dir = self.palace_path / "wings" / self.project / "rooms"
        if project_dir.exists():
            import shutil
            shutil.rmtree(project_dir)
            project_dir.mkdir(parents=True, exist_ok=True)


# ============================================================================
# Factory function
# ============================================================================

def create_memory(palace_path: Union[str, Path], project: str = "default") -> ***REMOVED***:
    """Create a memory instance."""
    return ***REMOVED***(palace_path, project)


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import sys
    
    palace_path = Path.home() / ".***REMOVED***" / "sbot-security"
    memory = ***REMOVED***(palace_path, project="test")
    
    print(f"***REMOVED*** available: {***REMOVED***}")
    print(f"Palace path: {palace_path}")
    print(f"Project: {memory.project}")
    print(f"Findings loaded: {len(memory.findings)}")
    print(f"Chains loaded: {len(memory.chains)}")
    
    # Test store and search
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        print("\nTesting memory operations...")
        
        # Store a conversation
        memory.store_conversation("user", "What SQL injection vulnerabilities do you see?")
        memory.store_conversation("assistant", "I found 3 SQL injection issues in the login endpoint.")
        
        # Search
        results = memory.search("SQL injection")
        print(f"\nSearch results for 'SQL injection':")
        for r in results[:5]:
            print(f"  [{r['type']}] {r['content'][:80]}...")
        
        # Get context
        context = memory.get_context_for_sbot()
        print(f"\nContext for S-Bot ({len(context)} chars):")
        print(context[:500])
