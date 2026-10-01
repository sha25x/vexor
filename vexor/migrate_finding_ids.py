#!/usr/bin/env python3
"""Migrate finding IDs to use 'f' prefix for Textual compatibility.

Run: python -m vexor.migrate_finding_ids

Scans all sessions in ~/.vexor/sessions/ and updates finding IDs
that start with a digit to start with 'f'.
"""

import json
from pathlib import Path


def migrate_session(session_dir: Path) -> int:
    """Migrate finding IDs in a single session. Returns count of migrated IDs."""
    memory_file = session_dir / "memory.json"
    if not memory_file.exists():
        return 0
    
    try:
        data = json.loads(memory_file.read_text())
    except Exception as e:
        print(f"  Error reading {memory_file}: {e}")
        return 0
    
    fs_entry = data.get("_finding_store")
    if not fs_entry:
        return 0
    
    # fs_entry is {"value": "{json string}", "time": ...}
    value = fs_entry.get("value")
    if not value:
        return 0
    
    try:
        findings_data = json.loads(value) if isinstance(value, str) else value
    except Exception as e:
        print(f"  Error parsing findings: {e}")
        return 0
    
    findings = findings_data.get("findings", [])
    if not findings:
        return 0
    
    migrated = 0
    for f in findings:
        old_id = f.get("id", "")
        if old_id and old_id[0].isdigit():
            new_id = f"f{old_id}"
            f["id"] = new_id
            migrated += 1
            print(f"  {old_id} -> {new_id}")
    
    if migrated > 0:
        # Write back
        findings_data["findings"] = findings
        fs_entry["value"] = json.dumps(findings_data)
        data["_finding_store"] = fs_entry
        memory_file.write_text(json.dumps(data, indent=2))
        print(f"  Saved {migrated} migrated finding(s)")
    
    return migrated


def main():
    palace = Path.home() / ".vexor" / "sessions"
    if not palace.exists():
        # one-release fallback to the legacy location
        legacy = Path.home() / ".***REMOVED***" / "vexor" / "sessions"
        if legacy.exists():
            palace = legacy
        else:
            print(f"No sessions found at {palace}")
            return
    
    total = 0
    for session_dir in palace.iterdir():
        if not session_dir.is_dir():
            continue
        print(f"Checking {session_dir.name}...")
        count = migrate_session(session_dir)
        total += count
    
    print(f"\nMigrated {total} finding ID(s) total.")


if __name__ == "__main__":
    main()
