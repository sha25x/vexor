#!/usr/bin/env python3
"""
Skill Loader - Indexes and loads 7000+ security skills from .vexor-skills/skill/

Features:
- Scans skill directories recursively for SKILL.md files
- Parses YAML frontmatter for metadata
- Builds CWE → Skill mapping for automatic selection
- Builds tech_stack → Skill mapping for fingerprint-based selection
- Supports skill chaining via chains_with field
- Lazy loading with caching

Usage:
    loader = SkillLoader("/path/to/.vexor-skills/skill")
    
    # Search skills
    skills = loader.search("sql injection")
    skills = loader.search_by_cwe("CWE-89")
    skills = loader.search_by_tech("mysql")
    
    # Load full skill content
    skill = loader.load("wstg-inpv-05")
    
    # Auto-match skills to findings
    matched = loader.match_to_findings(findings)
"""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict, Any, Set, Union
import yaml

# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class Skill:
    """Represents a security skill with metadata and content."""
    
    # Core identification
    name: str
    description: str
    path: Path
    
    # Classification
    category: str = ""
    version: str = ""
    author: str = ""
    tags: List[str] = field(default_factory=list)
    
    # Mappings for auto-selection
    cwe_ids: List[str] = field(default_factory=list)
    tech_stack: List[str] = field(default_factory=list)
    
    # Chaining
    chains_with: List[str] = field(default_factory=list)
    prerequisites: List[str] = field(default_factory=list)
    severity_boost: Dict[str, str] = field(default_factory=dict)
    
    # Framework-specific
    owasp_id: str = ""           # WSTG-INPV-05
    cis_id: str = ""             # 2.1.1
    cis_benchmark: str = ""      # CIS AWS Foundations v7.0.0
    technique_id: str = ""       # T1558.003 (MITRE ATT&CK)
    tactic: str = ""             # credential-access
    
    # Full content (lazy loaded)
    content: str = ""
    
    @property
    def is_wstg(self) -> bool:
        """Check if this is an OWASP WSTG skill."""
        return bool(self.owasp_id) or self.name.startswith("wstg-")
    
    @property
    def is_cis(self) -> bool:
        """Check if this is a CIS benchmark skill."""
        return bool(self.cis_id) or "cis" in self.name.lower()
    
    @property
    def is_mitre(self) -> bool:
        """Check if this is a MITRE ATT&CK skill."""
        return bool(self.technique_id) or self.name.startswith("T1")
    
    @property
    def is_nist(self) -> bool:
        """Check if this is a NIST skill."""
        return "nist" in str(self.path).lower() or any("nist" in t.lower() for t in self.tags)
    
    @property
    def skill_type(self) -> str:
        """Get the skill type/framework."""
        if self.is_wstg:
            return "OWASP-WSTG"
        elif self.is_cis:
            return "CIS"
        elif self.is_mitre:
            return "MITRE-ATT&CK"
        elif self.is_nist:
            return "NIST"
        else:
            return "Custom"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "skill_type": self.skill_type,
            "tags": self.tags,
            "cwe_ids": self.cwe_ids,
            "tech_stack": self.tech_stack,
            "chains_with": self.chains_with,
            "owasp_id": self.owasp_id,
            "cis_id": self.cis_id,
            "technique_id": self.technique_id,
        }


# ============================================================================
# Skill Loader
# ============================================================================

class SkillLoader:
    """
    Loads and indexes security skills from .vexor-skills/skill/ directory.
    
    Provides:
    - Fast search by keyword, CWE, tech stack
    - Automatic matching to ***REMOVED*** findings
    - Skill chaining support
    - Lazy loading with caching
    """
    
    # Common CWE to vulnerability type mappings (for findings without explicit CWE)
    VULN_TYPE_TO_CWE = {
        "sql_injection": "CWE-89",
        "sqli": "CWE-89",
        "xss": "CWE-79",
        "cross_site_scripting": "CWE-79",
        "command_injection": "CWE-78",
        "os_command_injection": "CWE-78",
        "path_traversal": "CWE-22",
        "directory_traversal": "CWE-22",
        "ssrf": "CWE-918",
        "server_side_request_forgery": "CWE-918",
        "xxe": "CWE-611",
        "xml_external_entity": "CWE-611",
        "csrf": "CWE-352",
        "cross_site_request_forgery": "CWE-352",
        "idor": "CWE-639",
        "insecure_direct_object_reference": "CWE-639",
        "broken_access_control": "CWE-639",
        "authentication_bypass": "CWE-287",
        "weak_authentication": "CWE-287",
        "jwt_vulnerability": "CWE-327",
        "weak_crypto": "CWE-327",
        "weak_encryption": "CWE-327",
        "hardcoded_credential": "CWE-798",
        "hardcoded_password": "CWE-798",
        "sensitive_data_exposure": "CWE-200",
        "information_disclosure": "CWE-200",
        "ldap_injection": "CWE-90",
        "ssti": "CWE-1336",
        "template_injection": "CWE-1336",
        "deserialization": "CWE-502",
        "insecure_deserialization": "CWE-502",
        "open_redirect": "CWE-601",
        "url_redirect": "CWE-601",
        "file_upload": "CWE-434",
        "unrestricted_upload": "CWE-434",
        "buffer_overflow": "CWE-120",
        "memory_corruption": "CWE-119",
        "race_condition": "CWE-362",
        "toctou": "CWE-367",
    }
    
    def __init__(self, skill_dir: Union[str, Path]):
        self.skill_dir = Path(skill_dir)
        
        # Index structures
        self._skills: Dict[str, Skill] = {}           # name -> Skill (metadata only)
        self._cwe_index: Dict[str, Set[str]] = {}     # CWE-ID -> set of skill names
        self._tech_index: Dict[str, Set[str]] = {}    # tech -> set of skill names
        self._tag_index: Dict[str, Set[str]] = {}     # tag -> set of skill names
        self._category_index: Dict[str, Set[str]] = {}  # category -> set of skill names
        
        # Cache for loaded content
        self._content_cache: Dict[str, str] = {}
        
        # Build index
        self._index_built = False
    
    def build_index(self, force: bool = False) -> int:
        """
        Scan skill directory and build index.
        
        Args:
            force: Rebuild index even if already built
            
        Returns:
            Number of skills indexed
        """
        if self._index_built and not force:
            return len(self._skills)
        
        self._skills.clear()
        self._cwe_index.clear()
        self._tech_index.clear()
        self._tag_index.clear()
        self._category_index.clear()
        
        # Find all SKILL.md files
        skill_files = list(self.skill_dir.rglob("SKILL.md"))
        
        for skill_path in skill_files:
            try:
                skill = self._parse_skill_metadata(skill_path)
                if skill:
                    self._add_to_index(skill)
            except Exception as e:
                # Skip malformed skills
                pass
        
        self._index_built = True
        return len(self._skills)
    
    def _parse_skill_metadata(self, path: Path) -> Optional[Skill]:
        """Parse YAML frontmatter from SKILL.md file."""
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        # Extract YAML frontmatter
        if not content.startswith('---'):
            return None
        
        try:
            # Find end of frontmatter
            end_idx = content.find('---', 3)
            if end_idx == -1:
                return None
            
            yaml_content = content[3:end_idx].strip()
            metadata = yaml.safe_load(yaml_content)
            
            if not metadata or not isinstance(metadata, dict):
                return None
            
            # Normalize CWE IDs
            cwe_ids = metadata.get('cwe_ids', []) or []
            normalized_cwes = []
            for cwe in cwe_ids:
                cwe_str = str(cwe)
                if not cwe_str.startswith("CWE-"):
                    cwe_str = f"CWE-{cwe_str}"
                normalized_cwes.append(cwe_str)
            
            return Skill(
                name=metadata.get('name', path.parent.name),
                description=metadata.get('description', ''),
                path=path,
                category=metadata.get('category', ''),
                version=metadata.get('version', ''),
                author=metadata.get('author', ''),
                tags=metadata.get('tags', []) or [],
                cwe_ids=normalized_cwes,
                tech_stack=metadata.get('tech_stack', []) or [],
                chains_with=metadata.get('chains_with', []) or [],
                prerequisites=metadata.get('prerequisites', []) or [],
                severity_boost=metadata.get('severity_boost', {}) or {},
                owasp_id=metadata.get('owasp_id', ''),
                cis_id=metadata.get('cis_id', ''),
                cis_benchmark=metadata.get('cis_benchmark', ''),
                technique_id=metadata.get('technique_id', ''),
                tactic=metadata.get('tactic', ''),
            )
            
        except yaml.YAMLError:
            return None
    
    def _add_to_index(self, skill: Skill):
        """Add a skill to all index structures."""
        self._skills[skill.name] = skill
        
        # Index by CWE
        for cwe in skill.cwe_ids:
            if cwe not in self._cwe_index:
                self._cwe_index[cwe] = set()
            self._cwe_index[cwe].add(skill.name)
        
        # Index by tech stack
        for tech in skill.tech_stack:
            tech_lower = tech.lower()
            if tech_lower not in self._tech_index:
                self._tech_index[tech_lower] = set()
            self._tech_index[tech_lower].add(skill.name)
        
        # Index by tags
        for tag in skill.tags:
            tag_lower = tag.lower()
            if tag_lower not in self._tag_index:
                self._tag_index[tag_lower] = set()
            self._tag_index[tag_lower].add(skill.name)
        
        # Index by category
        if skill.category:
            cat_lower = skill.category.lower()
            if cat_lower not in self._category_index:
                self._category_index[cat_lower] = set()
            self._category_index[cat_lower].add(skill.name)
    
    # ========================================================================
    # Search Methods
    # ========================================================================
    
    def search(self, query: str, limit: int = 20) -> List[Skill]:
        """
        Search skills by keyword (name, description, tags).
        
        Args:
            query: Search query
            limit: Max results
            
        Returns:
            List of matching skills
        """
        self.build_index()
        
        query_lower = query.lower()
        query_words = query_lower.split()
        
        scored_results: List[tuple] = []
        
        for name, skill in self._skills.items():
            score = 0
            
            # Exact name match
            if query_lower == name.lower():
                score += 100
            # Name contains query
            elif query_lower in name.lower():
                score += 50
            
            # Description match
            if skill.description and query_lower in skill.description.lower():
                score += 30
            
            # Tag match
            for tag in skill.tags:
                tag_str = str(tag).lower() if tag is not None else ""
                if query_lower in tag_str:
                    score += 20
                for word in query_words:
                    if word in tag_str:
                        score += 10
            
            # Category match
            if skill.category and query_lower in skill.category.lower():
                score += 15
            
            # OWASP ID match
            if skill.owasp_id and query_lower in skill.owasp_id.lower():
                score += 40
            
            # MITRE technique ID match
            if skill.technique_id and query_lower in skill.technique_id.lower():
                score += 40
            
            if score > 0:
                scored_results.append((score, skill))
        
        # Sort by score descending
        scored_results.sort(key=lambda x: x[0], reverse=True)
        
        return [skill for _, skill in scored_results[:limit]]
    
    def search_by_cwe(self, cwe_id: str) -> List[Skill]:
        """
        Find skills that address a specific CWE.
        
        Args:
            cwe_id: CWE identifier (e.g., "CWE-89" or "89")
            
        Returns:
            List of matching skills
        """
        self.build_index()
        
        # Normalize CWE ID
        if not cwe_id.startswith("CWE-"):
            cwe_id = f"CWE-{cwe_id}"
        
        skill_names = self._cwe_index.get(cwe_id, set())
        return [self._skills[name] for name in skill_names]
    
    def search_by_tech(self, tech: str) -> List[Skill]:
        """
        Find skills relevant to a technology.
        
        Args:
            tech: Technology name (e.g., "mysql", "nodejs")
            
        Returns:
            List of matching skills
        """
        self.build_index()
        
        tech_lower = tech.lower()
        skill_names = self._tech_index.get(tech_lower, set())
        return [self._skills[name] for name in skill_names]
    
    def search_by_category(self, category: str) -> List[Skill]:
        """
        Find skills in a category.
        
        Args:
            category: Category name (e.g., "input-validation", "authentication")
            
        Returns:
            List of matching skills
        """
        self.build_index()
        
        cat_lower = category.lower()
        skill_names = self._category_index.get(cat_lower, set())
        return [self._skills[name] for name in skill_names]
    
    # ── Semantic search via MiniLM embeddings ────────────────────────────
    # ponytail: embed skill descriptions once, cosine-search at query time.
    # ~80MB model, cached in ~/.cache/huggingface after first load.
    _semantic_model = None
    _semantic_embeddings = None  # numpy array (N, 384)
    _semantic_names = None       # list of skill names aligned to rows

    def _ensure_semantic_index(self):
        """Build the embedding index on first call. Lazy — no cost if never used."""
        if self._semantic_embeddings is not None:
            return
        self.build_index()
        try:
            from sentence_transformers import SentenceTransformer
            import numpy as np
        except ImportError:
            return  # graceful degrade — keyword search still works

        if self._semantic_model is None:
            SkillLoader._semantic_model = SentenceTransformer(
                "sentence-transformers/all-MiniLM-L6-v2"
            )
        # Build description corpus — name + description + tags
        names = []
        texts = []
        for name, skill in self._skills.items():
            if not skill.description:
                continue
            text = f"{name} {skill.description} {' '.join(str(t) for t in skill.tags if t)}"
            names.append(name)
            texts.append(text)
        if not texts:
            return
        self._semantic_embeddings = self._semantic_model.encode(
            texts, batch_size=256, show_progress_bar=False, normalize_embeddings=True
        )
        self._semantic_names = names

    def semantic_search(self, query: str, limit: int = 5) -> List[Skill]:
        """Search skills by semantic similarity using MiniLM embeddings.

        Returns top-K skills whose descriptions are closest to the query.
        Falls back to keyword search() if MiniLM isn't available.
        """
        self._ensure_semantic_index()
        if self._semantic_embeddings is None or self._semantic_model is None:
            return self.search(query, limit=limit)

        import numpy as np
        q_emb = self._semantic_model.encode(
            [query], normalize_embeddings=True
        )
        scores = np.dot(self._semantic_embeddings, q_emb.T).flatten()
        top_idx = np.argsort(scores)[::-1][:limit]
        results = []
        for idx in top_idx:
            name = self._semantic_names[idx]
            skill = self._skills.get(name)
            if skill:
                results.append(skill)
        return results

    def get_skill(self, name: str) -> Optional[Skill]:
        """Get skill metadata by name."""
        self.build_index()
        return self._skills.get(name)
    
    def load(self, name: str) -> Optional[Skill]:
        """
        Load full skill content (with caching).
        
        Args:
            name: Skill name
            
        Returns:
            Skill with content loaded, or None if not found
        """
        self.build_index()
        
        skill = self._skills.get(name)
        if not skill:
            return None
        
        # Load content if not cached
        if name not in self._content_cache:
            with open(skill.path, 'r', encoding='utf-8', errors='ignore') as f:
                self._content_cache[name] = f.read()
        
        # Return skill with content
        skill.content = self._content_cache[name]
        return skill
    
    def get_chain(self, skill_name: str, depth: int = 2) -> List[Skill]:
        """
        Get skills in the chain starting from a skill.
        
        Args:
            skill_name: Starting skill name
            depth: How deep to follow chains
            
        Returns:
            List of chained skills (including original)
        """
        self.build_index()
        
        result = []
        visited = set()
        to_visit = [(skill_name, 0)]
        
        while to_visit:
            name, current_depth = to_visit.pop(0)
            
            if name in visited or current_depth > depth:
                continue
            
            visited.add(name)
            skill = self._skills.get(name)
            
            if skill:
                result.append(skill)
                
                # Add chained skills
                for chained in skill.chains_with:
                    if chained not in visited:
                        to_visit.append((chained, current_depth + 1))
        
        return result
    
    # ========================================================================
    # Finding Matching
    # ========================================================================
    
    def match_to_findings(
        self,
        findings: List[Dict[str, Any]],
        include_chains: bool = True
    ) -> List[Dict[str, Any]]:
        """
        Automatically match skills to ***REMOVED*** findings.
        
        This is the core intelligence - maps vulnerabilities to relevant testing skills.
        
        Args:
            findings: List of findings from ***REMOVED***/DefectDojo
            include_chains: Also include chained skills
            
        Returns:
            List of dicts with skill, finding, match_reason, priority
        """
        self.build_index()
        
        matches = []
        matched_skills = set()  # Avoid duplicates
        
        for finding in findings:
            # Extract matching criteria from finding
            cwe = finding.get("cwe")
            vuln_type = (
                finding.get("vuln_id_from_tool", "") or 
                finding.get("title", "") or 
                ""
            ).lower().replace(" ", "_").replace("-", "_")
            severity = finding.get("severity", "Medium")
            
            # Priority based on severity
            priority = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}.get(severity, 3)
            
            # Method 1: Direct CWE match
            if cwe:
                cwe_str = f"CWE-{cwe}" if not str(cwe).startswith("CWE-") else str(cwe)
                for skill in self.search_by_cwe(cwe_str):
                    if skill.name not in matched_skills:
                        matched_skills.add(skill.name)
                        matches.append({
                            "skill": skill,
                            "finding": finding,
                            "match_reason": f"CWE match ({cwe_str})",
                            "priority": priority,
                        })
            
            # Method 2: Vulnerability type → CWE → Skills
            inferred_cwe = None
            for vuln_pattern, mapped_cwe in self.VULN_TYPE_TO_CWE.items():
                if vuln_pattern in vuln_type:
                    inferred_cwe = mapped_cwe
                    break
            
            if inferred_cwe:
                for skill in self.search_by_cwe(inferred_cwe):
                    if skill.name not in matched_skills:
                        matched_skills.add(skill.name)
                        matches.append({
                            "skill": skill,
                            "finding": finding,
                            "match_reason": f"Vuln type inference ({vuln_type} → {inferred_cwe})",
                            "priority": priority,
                        })
            
            # Method 3: Keyword search in finding description
            desc = finding.get("description", "")[:200].lower()
            keywords = ["injection", "xss", "csrf", "authentication", "authorization", 
                       "traversal", "ssrf", "xxe", "deserialization", "overflow"]
            
            for keyword in keywords:
                if keyword in desc or keyword in vuln_type:
                    for skill in self.search(keyword, limit=3):
                        if skill.name not in matched_skills and skill.is_wstg:
                            matched_skills.add(skill.name)
                            matches.append({
                                "skill": skill,
                                "finding": finding,
                                "match_reason": f"Keyword match ({keyword})",
                                "priority": priority + 1,  # Slightly lower priority
                            })
        
        # Include chained skills
        if include_chains:
            chain_matches = []
            for match in matches:
                skill = match["skill"]
                for chained_name in skill.chains_with:
                    if chained_name not in matched_skills:
                        chained_skill = self.get_skill(chained_name)
                        if chained_skill:
                            matched_skills.add(chained_name)
                            chain_matches.append({
                                "skill": chained_skill,
                                "finding": match["finding"],
                                "match_reason": f"Chain from {skill.name} ({skill.severity_boost.get(chained_name, 'related')})",
                                "priority": match["priority"] + 1,
                            })
            matches.extend(chain_matches)
        
        # Sort by priority
        matches.sort(key=lambda x: x["priority"])
        
        return matches
    
    def match_to_tech_stack(self, tech_stack: List[str]) -> List[Skill]:
        """
        Match skills to detected technology stack.
        
        Args:
            tech_stack: List of detected technologies
            
        Returns:
            List of relevant skills
        """
        self.build_index()
        
        matched = set()
        skills = []
        
        for tech in tech_stack:
            for skill in self.search_by_tech(tech):
                if skill.name not in matched:
                    matched.add(skill.name)
                    skills.append(skill)
        
        return skills
    
    # ========================================================================
    # Statistics
    # ========================================================================
    
    def get_stats(self) -> Dict[str, Any]:
        """Get index statistics."""
        self.build_index()
        
        # Count by type
        by_type = {"OWASP-WSTG": 0, "CIS": 0, "MITRE-ATT&CK": 0, "NIST": 0, "Custom": 0}
        for skill in self._skills.values():
            by_type[skill.skill_type] += 1
        
        return {
            "total_skills": len(self._skills),
            "by_type": by_type,
            "unique_cwes": len(self._cwe_index),
            "unique_techs": len(self._tech_index),
            "unique_categories": len(self._category_index),
            "unique_tags": len(self._tag_index),
        }
    
    def list_categories(self) -> List[str]:
        """List all categories."""
        self.build_index()
        return sorted(self._category_index.keys())
    
    def list_cwes(self) -> List[str]:
        """List all CWEs covered."""
        self.build_index()
        return sorted(self._cwe_index.keys())


# ============================================================================
# Content helpers — strip non-offensive sections from skill markdown
# ============================================================================

def strip_yaml_frontmatter(content: str) -> str:
    """Remove YAML frontmatter (---...---) from skill content."""
    if not content.startswith("---"):
        return content
    end = content.find("---", 3)
    return content[end + 3:].strip() if end != -1 else content


def strip_defensive_sections(content: str) -> str:
    """Strip Remediation/References/etc. — keep offensive methodology only."""
    for heading in ("Remediation", "Risk Assessment", "CWE Categories", "References", "Checklist"):
        content = re.sub(
            rf'(^|\n)## {re.escape(heading)}[\s\S]*?(?=\n## (?!{re.escape(heading)})|$)',
            "", content)
    return content.strip()


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import argparse
    import sys
    
    # Find skill directory
    script_dir = Path(__file__).parent.parent.parent
    skill_dir = script_dir / ".vexor-skills" / "skill"
    
    if not skill_dir.exists():
        print(f"Skill directory not found: {skill_dir}")
        sys.exit(1)
    
    parser = argparse.ArgumentParser(description="Skill Loader CLI")
    parser.add_argument("command", choices=["stats", "search", "cwe", "tech", "load", "chain"])
    parser.add_argument("query", nargs="?", help="Search query or skill name")
    parser.add_argument("--limit", "-l", type=int, default=10, help="Max results")
    
    args = parser.parse_args()
    
    print(f"Loading skills from: {skill_dir}")
    loader = SkillLoader(skill_dir)
    count = loader.build_index()
    print(f"Indexed {count} skills\n")
    
    if args.command == "stats":
        stats = loader.get_stats()
        print("Statistics:")
        print(f"  Total skills: {stats['total_skills']}")
        print(f"  By type:")
        for t, c in stats['by_type'].items():
            print(f"    {t}: {c}")
        print(f"  Unique CWEs: {stats['unique_cwes']}")
        print(f"  Unique techs: {stats['unique_techs']}")
        print(f"  Unique categories: {stats['unique_categories']}")
    
    elif args.command == "search":
        if not args.query:
            print("Query required")
            sys.exit(1)
        
        skills = loader.search(args.query, limit=args.limit)
        print(f"Found {len(skills)} skills for '{args.query}':\n")
        for skill in skills:
            print(f"  {skill.name:40} [{skill.skill_type:12}] {skill.description[:50]}")
    
    elif args.command == "cwe":
        if not args.query:
            print("CWE ID required")
            sys.exit(1)
        
        skills = loader.search_by_cwe(args.query)
        print(f"Found {len(skills)} skills for {args.query}:\n")
        for skill in skills:
            print(f"  {skill.name:40} {skill.description[:50]}")
    
    elif args.command == "tech":
        if not args.query:
            print("Tech name required")
            sys.exit(1)
        
        skills = loader.search_by_tech(args.query)
        print(f"Found {len(skills)} skills for '{args.query}':\n")
        for skill in skills:
            print(f"  {skill.name:40} {skill.description[:50]}")
    
    elif args.command == "load":
        if not args.query:
            print("Skill name required")
            sys.exit(1)
        
        skill = loader.load(args.query)
        if skill:
            print(f"Skill: {skill.name}")
            print(f"Type: {skill.skill_type}")
            print(f"Description: {skill.description}")
            print(f"CWEs: {', '.join(skill.cwe_ids)}")
            print(f"Tech: {', '.join(skill.tech_stack)}")
            print(f"Chains with: {', '.join(skill.chains_with)}")
            print(f"\n--- Content Preview ---\n")
            print(skill.content[:2000])
        else:
            print(f"Skill not found: {args.query}")
    
    elif args.command == "chain":
        if not args.query:
            print("Skill name required")
            sys.exit(1)
        
        skills = loader.get_chain(args.query)
        print(f"Chain starting from '{args.query}':\n")
        for skill in skills:
            print(f"  {skill.name:40} {skill.description[:50]}")
