#!/usr/bin/env python3
"""
Vexor Steering Module - Human-in-the-Loop Intelligence

Memory exists for the HUMAN operator to:
1. Flag findings that need manual attention
2. Add notes/context LLM can't infer
3. Mark priority based on business knowledge
4. Create manual chains the LLM missed
5. Recall similar issues from past projects

The LLM is good at mechanical verification.
The human brings intuition, context, and experience.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from enum import Enum

log = logging.getLogger("vexor.steering")


class Flag(Enum):
    """Human flags for findings"""
    PRIORITY = "priority"           # Business-critical, test first
    SUSPICIOUS = "suspicious"       # Smells wrong, needs manual look
    CHAIN_START = "chain_start"     # Potential chain entry point
    CHAIN_END = "chain_end"         # Potential chain exit/impact
    FALSE_POSITIVE = "fp"           # Human determined FP
    CONFIRMED = "confirmed"         # Human confirmed true positive
    RETEST = "retest"               # Need to test again
    BLOCKED = "blocked"             # Can't test (needs setup, creds, etc)
    INTERESTING = "interesting"     # Worth deeper investigation


@dataclass
class HumanNote:
    """A human note attached to a finding"""
    finding_id: str
    note: str
    created_at: str
    tags: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return {
            'finding_id': self.finding_id,
            'note': self.note,
            'created_at': self.created_at,
            'tags': self.tags,
        }


@dataclass
class ManualChain:
    """A chain manually identified by human"""
    name: str
    finding_ids: List[str]
    description: str
    attack_flow: str
    created_at: str
    priority: int = 1
    
    def to_dict(self) -> Dict:
        return {
            'name': self.name,
            'finding_ids': self.finding_ids,
            'description': self.description,
            'attack_flow': self.attack_flow,
            'created_at': self.created_at,
            'priority': self.priority,
        }


@dataclass 
class Bookmark:
    """Bookmark a finding for later attention"""
    finding_id: str
    reason: str
    flag: Flag
    created_at: str
    
    def to_dict(self) -> Dict:
        return {
            'finding_id': self.finding_id,
            'reason': self.reason,
            'flag': self.flag.value,
            'created_at': self.created_at,
        }


class SteeringMemory:
    """
    Human steering memory - persists across sessions.
    
    This is NOT for LLM context. This is for YOU to:
    - Track what you've looked at
    - Note things that seem off
    - Flag priorities based on business knowledge
    - Create chains the LLM missed
    - Recall patterns from past experience
    """
    
    def __init__(self, storage_path: Path, project: str = "default"):
        self.storage_path = storage_path / "steering" / project
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.project = project
        
        # In-memory state
        self.notes: Dict[str, List[HumanNote]] = {}      # finding_id -> notes
        self.bookmarks: Dict[str, Bookmark] = {}          # finding_id -> bookmark
        self.manual_chains: List[ManualChain] = []
        self.priority_overrides: Dict[str, int] = {}      # finding_id -> priority (1-5)
        self.investigation_log: List[Dict] = []           # What you've looked at
        
        self._load()
    
    def _load(self):
        """Load steering data from disk"""
        state_file = self.storage_path / "steering_state.json"
        if state_file.exists():
            try:
                data = json.loads(state_file.read_text())
                
                # Load notes
                for fid, notes_data in data.get('notes', {}).items():
                    self.notes[fid] = [
                        HumanNote(**n) for n in notes_data
                    ]
                
                # Load bookmarks
                for fid, bm_data in data.get('bookmarks', {}).items():
                    bm_data['flag'] = Flag(bm_data['flag'])
                    self.bookmarks[fid] = Bookmark(**bm_data)
                
                # Load manual chains
                self.manual_chains = [
                    ManualChain(**c) for c in data.get('manual_chains', [])
                ]
                
                # Load priority overrides
                self.priority_overrides = data.get('priority_overrides', {})
                
                # Load investigation log
                self.investigation_log = data.get('investigation_log', [])
                
            except Exception as e:
                log.error(f"Failed to load steering state: {e}")
    
    def _save(self):
        """Persist steering data to disk"""
        state_file = self.storage_path / "steering_state.json"
        
        data = {
            'notes': {
                fid: [n.to_dict() for n in notes]
                for fid, notes in self.notes.items()
            },
            'bookmarks': {
                fid: bm.to_dict() for fid, bm in self.bookmarks.items()
            },
            'manual_chains': [c.to_dict() for c in self.manual_chains],
            'priority_overrides': self.priority_overrides,
            'investigation_log': self.investigation_log[-100:],  # Keep last 100
        }
        
        state_file.write_text(json.dumps(data, indent=2))
    
    # ═══════════════════════════════════════════════════════════════════════
    # NOTE OPERATIONS
    # ═══════════════════════════════════════════════════════════════════════
    
    def add_note(self, finding_id: str, note: str, tags: List[str] = None) -> HumanNote:
        """
        Add a note to a finding.
        
        Example:
            /note F12 "taint chain looks incomplete - source might be elsewhere"
            /note F03 "similar to CVE-2023-1234 pattern" #cve #auth
        """
        human_note = HumanNote(
            finding_id=finding_id,
            note=note,
            created_at=datetime.now().isoformat(),
            tags=tags or [],
        )
        
        if finding_id not in self.notes:
            self.notes[finding_id] = []
        self.notes[finding_id].append(human_note)
        
        self._save()
        return human_note
    
    def get_notes(self, finding_id: str) -> List[HumanNote]:
        """Get all notes for a finding"""
        return self.notes.get(finding_id, [])
    
    def search_notes(self, query: str) -> List[HumanNote]:
        """Search across all notes"""
        query_lower = query.lower()
        results = []
        
        for notes in self.notes.values():
            for note in notes:
                if query_lower in note.note.lower() or any(query_lower in t.lower() for t in note.tags):
                    results.append(note)
        
        return results
    
    # ═══════════════════════════════════════════════════════════════════════
    # BOOKMARK / FLAG OPERATIONS
    # ═══════════════════════════════════════════════════════════════════════
    
    def flag(self, finding_id: str, flag: Flag, reason: str = "") -> Bookmark:
        """
        Flag a finding for attention.
        
        Examples:
            /flag F12 priority "payment flow - business critical"
            /flag F03 suspicious "taint chain doesn't make sense"
            /flag F07 chain_start "leaks admin token"
            /flag F15 fp "tested manually, not exploitable"
        """
        bookmark = Bookmark(
            finding_id=finding_id,
            reason=reason,
            flag=flag,
            created_at=datetime.now().isoformat(),
        )
        self.bookmarks[finding_id] = bookmark
        self._save()
        return bookmark
    
    def unflag(self, finding_id: str):
        """Remove flag from finding"""
        if finding_id in self.bookmarks:
            del self.bookmarks[finding_id]
            self._save()
    
    def get_flagged(self, flag: Flag = None) -> List[Bookmark]:
        """Get all flagged findings, optionally filtered by flag type"""
        if flag:
            return [bm for bm in self.bookmarks.values() if bm.flag == flag]
        return list(self.bookmarks.values())
    
    def get_flag(self, finding_id: str) -> Optional[Bookmark]:
        """Get flag for a specific finding"""
        return self.bookmarks.get(finding_id)
    
    # ═══════════════════════════════════════════════════════════════════════
    # PRIORITY OVERRIDE
    # ═══════════════════════════════════════════════════════════════════════
    
    def set_priority(self, finding_id: str, priority: int):
        """
        Override LLM-assigned priority based on human knowledge.
        
        Priority 1 = highest (test first)
        Priority 5 = lowest (test last or skip)
        
        Example:
            /priority F12 1  # This is in payment flow, test first
            /priority F03 5  # Internal tool, low risk
        """
        if 1 <= priority <= 5:
            self.priority_overrides[finding_id] = priority
            self._save()
    
    def get_priority(self, finding_id: str) -> Optional[int]:
        """Get human-set priority override"""
        return self.priority_overrides.get(finding_id)
    
    def clear_priority(self, finding_id: str):
        """Remove priority override"""
        if finding_id in self.priority_overrides:
            del self.priority_overrides[finding_id]
            self._save()
    
    # ═══════════════════════════════════════════════════════════════════════
    # MANUAL CHAIN CREATION
    # ═══════════════════════════════════════════════════════════════════════
    
    def create_chain(
        self, 
        name: str, 
        finding_ids: List[str], 
        description: str,
        attack_flow: str = ""
    ) -> ManualChain:
        """
        Create a manual attack chain the LLM missed.
        
        Example:
            /chain "Admin Takeover" F03,F07,F12 "IDOR leaks token, use token to reset admin password, SQLi in admin panel"
        """
        chain = ManualChain(
            name=name,
            finding_ids=finding_ids,
            description=description,
            attack_flow=attack_flow,
            created_at=datetime.now().isoformat(),
            priority=1,
        )
        self.manual_chains.append(chain)
        self._save()
        return chain
    
    def get_chains(self) -> List[ManualChain]:
        """Get all manual chains"""
        return self.manual_chains
    
    def delete_chain(self, name: str):
        """Delete a manual chain"""
        self.manual_chains = [c for c in self.manual_chains if c.name != name]
        self._save()
    
    # ═══════════════════════════════════════════════════════════════════════
    # INVESTIGATION LOG
    # ═══════════════════════════════════════════════════════════════════════
    
    def log_investigation(self, finding_id: str, action: str, result: str = ""):
        """
        Log what you've looked at - helps track progress and avoid re-work.
        
        Automatic logging when you:
        - View a finding
        - Run a manual test
        - Make a decision
        """
        entry = {
            'finding_id': finding_id,
            'action': action,
            'result': result,
            'timestamp': datetime.now().isoformat(),
        }
        self.investigation_log.append(entry)
        self._save()
    
    def get_investigation_history(self, finding_id: str = None) -> List[Dict]:
        """Get investigation history, optionally for a specific finding"""
        if finding_id:
            return [e for e in self.investigation_log if e['finding_id'] == finding_id]
        return self.investigation_log
    
    def get_uninvestigated(self, all_finding_ids: List[str]) -> List[str]:
        """Get findings you haven't looked at yet"""
        investigated = {e['finding_id'] for e in self.investigation_log}
        return [fid for fid in all_finding_ids if fid not in investigated]
    
    # ═══════════════════════════════════════════════════════════════════════
    # RECALL - Cross-Project Pattern Matching
    # ═══════════════════════════════════════════════════════════════════════
    
    def recall(self, query: str) -> List[Dict]:
        """
        Search across ALL projects for similar patterns.
        
        Example:
            /recall "auth bypass JWT"  # Find similar issues from past projects
            /recall "payment SQLi"     # Have I seen this before?
        
        This searches:
        - Your notes across all projects
        - Manual chains you've created
        - Investigation logs
        """
        results = []
        query_lower = query.lower()
        
        # Search all project directories
        steering_root = self.storage_path.parent
        if steering_root.exists():
            for project_dir in steering_root.iterdir():
                if project_dir.is_dir():
                    state_file = project_dir / "steering_state.json"
                    if state_file.exists():
                        try:
                            data = json.loads(state_file.read_text())
                            project_name = project_dir.name
                            
                            # Search notes
                            for fid, notes in data.get('notes', {}).items():
                                for note in notes:
                                    if query_lower in note.get('note', '').lower():
                                        results.append({
                                            'type': 'note',
                                            'project': project_name,
                                            'finding_id': fid,
                                            'content': note.get('note'),
                                            'date': note.get('created_at'),
                                        })
                            
                            # Search chains
                            for chain in data.get('manual_chains', []):
                                if query_lower in chain.get('description', '').lower() or \
                                   query_lower in chain.get('name', '').lower():
                                    results.append({
                                        'type': 'chain',
                                        'project': project_name,
                                        'name': chain.get('name'),
                                        'content': chain.get('description'),
                                        'date': chain.get('created_at'),
                                    })
                                    
                        except Exception:
                            pass
        
        return results
    
    # ═══════════════════════════════════════════════════════════════════════
    # STEERING SUMMARY - What needs human attention?
    # ═══════════════════════════════════════════════════════════════════════
    
    def get_steering_summary(self, all_findings: List[Dict]) -> Dict:
        """
        Get a summary of what needs human attention.
        
        Returns:
            - Flagged findings by type
            - Uninvestigated count
            - Manual chains to test
            - Priority overrides
        """
        all_ids = [f.get('id', f'F{i+1}') for i, f in enumerate(all_findings)]
        
        return {
            'total_findings': len(all_findings),
            'uninvestigated': len(self.get_uninvestigated(all_ids)),
            'flagged': {
                'priority': len(self.get_flagged(Flag.PRIORITY)),
                'suspicious': len(self.get_flagged(Flag.SUSPICIOUS)),
                'chain_candidates': len(self.get_flagged(Flag.CHAIN_START)) + len(self.get_flagged(Flag.CHAIN_END)),
                'confirmed_fp': len(self.get_flagged(Flag.FALSE_POSITIVE)),
                'confirmed_tp': len(self.get_flagged(Flag.CONFIRMED)),
                'needs_retest': len(self.get_flagged(Flag.RETEST)),
                'blocked': len(self.get_flagged(Flag.BLOCKED)),
            },
            'manual_chains': len(self.manual_chains),
            'priority_overrides': len(self.priority_overrides),
            'notes_count': sum(len(notes) for notes in self.notes.values()),
        }
    
    def get_human_prioritized_findings(self, findings: List[Dict]) -> List[Dict]:
        """
        Re-sort findings based on human steering.
        
        Order:
        1. Human priority overrides (priority 1 first)
        2. Flagged as 'priority'
        3. Flagged as 'suspicious'
        4. Has notes (you've been thinking about it)
        5. Rest by original order
        """
        def sort_key(f):
            fid = f.get('id', '')
            
            # Priority override takes precedence
            override = self.priority_overrides.get(fid)
            if override:
                return (0, override, 0)
            
            # Flags
            bookmark = self.bookmarks.get(fid)
            if bookmark:
                if bookmark.flag == Flag.PRIORITY:
                    return (1, 0, 0)
                if bookmark.flag == Flag.SUSPICIOUS:
                    return (1, 1, 0)
                if bookmark.flag == Flag.RETEST:
                    return (1, 2, 0)
                if bookmark.flag == Flag.FALSE_POSITIVE:
                    return (3, 0, 0)  # Push FPs to end
            
            # Has notes = you've been thinking about it
            if fid in self.notes:
                return (2, 0, len(self.notes[fid]))
            
            # Default
            return (2, 5, 0)
        
        return sorted(findings, key=sort_key)


# ═══════════════════════════════════════════════════════════════════════════════
# CLI COMMANDS FOR STEERING
# ═══════════════════════════════════════════════════════════════════════════════

def parse_steering_command(cmd: str, steering: SteeringMemory, findings: List[Dict]) -> Optional[str]:
    """
    Parse and execute steering commands.
    
    Commands:
        /note F12 "your note here" #tag1 #tag2
        /flag F12 priority "reason"
        /unflag F12
        /priority F12 1
        /chain "Name" F01,F02,F03 "description"
        /recall "search query"
        /status
        /flagged [type]
        /notes [finding_id]
    """
    import re
    parts = cmd.strip().split(maxsplit=1)
    if not parts:
        return None
    
    command = parts[0].lower()
    args = parts[1] if len(parts) > 1 else ""
    
    # Helper to get finding by ID
    def get_finding(fid: str) -> Optional[Dict]:
        # Support F01, F1, 1 formats
        fid_clean = fid.upper().lstrip('F').lstrip('0')
        for i, f in enumerate(findings):
            if f.get('id', '').upper().lstrip('F').lstrip('0') == fid_clean:
                return f
            if str(i + 1) == fid_clean:
                return f
        return None
    
    def normalize_fid(fid: str) -> str:
        """Normalize finding ID to F01 format"""
        fid_clean = fid.upper().lstrip('F').lstrip('0') or '0'
        return f"F{int(fid_clean):02d}"
    
    if command == '/note':
        # /note F12 "note text" #tag1 #tag2
        match = re.match(r'(\S+)\s+["\'](.+?)["\'](.*)$', args)
        if match:
            fid, note, tag_str = match.groups()
            tags = re.findall(r'#(\w+)', tag_str)
            fid = normalize_fid(fid)
            steering.add_note(fid, note, tags)
            return f"Note added to {fid}"
        else:
            # No quotes - take rest as note
            match = re.match(r'(\S+)\s+(.+)$', args)
            if match:
                fid, note = match.groups()
                fid = normalize_fid(fid)
                steering.add_note(fid, note)
                return f"Note added to {fid}"
        return "Usage: /note F12 \"your note\" #tag"
    
    elif command == '/flag':
        # /flag F12 priority "reason"
        match = re.match(r'(\S+)\s+(\w+)\s*(.*)$', args)
        if match:
            fid, flag_type, reason = match.groups()
            fid = normalize_fid(fid)
            reason = reason.strip('"\'')
            
            try:
                flag = Flag(flag_type.lower())
                steering.flag(fid, flag, reason)
                return f"Flagged {fid} as {flag.value}"
            except ValueError:
                valid = ", ".join(f.value for f in Flag)
                return f"Invalid flag. Valid flags: {valid}"
        return "Usage: /flag F12 priority \"reason\""
    
    elif command == '/unflag':
        fid = normalize_fid(args.strip())
        steering.unflag(fid)
        return f"Unflagged {fid}"
    
    elif command == '/priority':
        # /priority F12 1
        match = re.match(r'(\S+)\s+(\d)$', args)
        if match:
            fid, pri = match.groups()
            fid = normalize_fid(fid)
            steering.set_priority(fid, int(pri))
            return f"Set {fid} priority to {pri}"
        return "Usage: /priority F12 1 (1=highest, 5=lowest)"
    
    elif command == '/chain':
        # /chain "Name" F01,F02,F03 "description"
        match = re.match(r'["\'](.+?)["\']\s+(\S+)\s+["\'](.+)["\']$', args)
        if match:
            name, fids, desc = match.groups()
            fid_list = [normalize_fid(f.strip()) for f in fids.split(',')]
            steering.create_chain(name, fid_list, desc)
            return f"Chain '{name}' created with {len(fid_list)} findings"
        return 'Usage: /chain "Chain Name" F01,F02,F03 "description"'
    
    elif command == '/recall':
        query = args.strip('"\'')
        results = steering.recall(query)
        if results:
            lines = [f"Found {len(results)} matches:"]
            for r in results[:10]:
                lines.append(f"  [{r['project']}] {r['type']}: {r['content'][:50]}...")
            return "\n".join(lines)
        return "No matches found"
    
    elif command == '/status':
        summary = steering.get_steering_summary(findings)
        lines = [
            "═══ STEERING STATUS ═══",
            f"Total findings: {summary['total_findings']}",
            f"Uninvestigated: {summary['uninvestigated']}",
            f"Notes: {summary['notes_count']}",
            f"Manual chains: {summary['manual_chains']}",
            "",
            "Flagged:",
        ]
        for flag_type, count in summary['flagged'].items():
            if count > 0:
                lines.append(f"  {flag_type}: {count}")
        return "\n".join(lines)
    
    elif command == '/flagged':
        flag_type = args.strip().lower() if args else None
        
        if flag_type:
            try:
                flag = Flag(flag_type)
                bookmarks = steering.get_flagged(flag)
            except ValueError:
                valid = ", ".join(f.value for f in Flag)
                return f"Invalid flag. Valid: {valid}"
        else:
            bookmarks = steering.get_flagged()
        
        if not bookmarks:
            return "No flagged findings"
        
        lines = [f"Flagged findings ({len(bookmarks)}):"]
        for bm in bookmarks:
            lines.append(f"  {bm.finding_id} [{bm.flag.value}] {bm.reason[:40]}")
        return "\n".join(lines)
    
    elif command == '/notes':
        if args:
            fid = normalize_fid(args.strip())
            notes = steering.get_notes(fid)
            if not notes:
                return f"No notes for {fid}"
            lines = [f"Notes for {fid}:"]
            for note in notes:
                tags = " ".join(f"#{t}" for t in note.tags) if note.tags else ""
                lines.append(f"  [{note.created_at[:10]}] {note.note} {tags}")
            return "\n".join(lines)
        else:
            # Show all notes summary
            total = sum(len(notes) for notes in steering.notes.values())
            return f"{total} notes across {len(steering.notes)} findings. Use /notes F12 to see specific."
    
    elif command == '/chains':
        chains = steering.get_chains()
        if not chains:
            return "No manual chains. Use /chain to create one."
        lines = ["Manual chains:"]
        for c in chains:
            lines.append(f"  {c.name}: {' → '.join(c.finding_ids)}")
            lines.append(f"    {c.description[:60]}")
        return "\n".join(lines)
    
    return None  # Not a steering command
