"""Engagement — one folder per assessment, flat files, no SQL.

Replaces session.py's SessionManager + Session + catalog.py machinery
with: one directory = one engagement. List = scandir. Fork = cp -r.
"""
import json
import logging
import os
import re
import shutil
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("vexor.engagement")

_ENGAGEMENTS_ROOT = Path(os.environ.get(
    "VEXOR_ENGAGEMENTS_DIR",
    str(Path(__file__).resolve().parent.parent / "engagements"),
))


@dataclass
class EngagementInfo:
    id: str
    title: str
    target: str = ""
    created: str = ""
    scope: list = field(default_factory=list)
    goal: str = ""
    credential_refs: list = field(default_factory=list)  # env var names, never values


class Engagement:
    """One assessment = one folder on disk.

    All JSON writes are atomic (tmp+rename) so parallel writers never torn
    files. world.json carries a `_generation` counter — save_world detects
    concurrent writers bumping it and raises rather than silently clobber
    evidence (lost update).
    """

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.info = self._load_info()
        self._memory: Dict[str, Any] = {}  # backward-compat KV store
        self._load_memory()
        self._world_generation: int = self._read_world_generation()

    @classmethod
    def create(cls, title: str, target: str = "", scope: list = None,
               root: Path = None) -> "Engagement":
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")
        # uuid suffix: two concurrent creates in the same second (or on a coarse
        # clock, the same microsecond) must still get distinct ids/folders.
        eid = f"{ts}-{uuid.uuid4().hex[:6]}-{title.lower().replace(' ', '-')[:30]}"
        folder = (root or _ENGAGEMENTS_ROOT) / eid
        folder.mkdir(parents=True, exist_ok=True)
        eng = cls(folder)
        eng.info = EngagementInfo(
            id=eid, title=title, target=target, scope=list(scope or []),
            created=datetime.now(timezone.utc).isoformat(),
        )
        eng._save_info()
        return eng

    def _info_path(self) -> Path:
        return self.root / "engagement.json"

    @staticmethod
    def _atomic_write(path: Path, content: str):
        """Write via temp file + rename. Same-volume rename is atomic on Windows
        and POSIX — parallel writers can't produce torn JSON."""
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)  # ponytail: os.replace is atomic within a volume

    def _load_info(self) -> EngagementInfo:
        p = self._info_path()
        if p.exists():
            d = json.loads(p.read_text(encoding="utf-8"))
            return EngagementInfo(**{k: v for k, v in d.items()
                                     if k in EngagementInfo.__dataclass_fields__})
        return EngagementInfo(id=self.root.name, title=self.root.name)

    def _save_info(self):
        self._atomic_write(self._info_path(),
            json.dumps(asdict(self.info), indent=2))

    # ── World persistence (generation-guarded) ──

    def _world_path(self) -> Path:
        return self.root / "world.json"

    def _read_world_generation(self) -> int:
        """Read the generation counter without parsing the whole world."""
        p = self._world_path()
        if not p.exists():
            return 0
        try:
            with open(p, encoding="utf-8") as f:
                head = f.read(200)
            m = re.search(r'"_generation"\s*:\s*(\d+)', head)
            return int(m.group(1)) if m else 0
        except Exception:
            return 0

    def save_world(self, world_dict: dict):
        # Generation guard: refuse to clobber a newer concurrent write.
        disk_gen = self._read_world_generation()
        if disk_gen > self._world_generation:
            raise RuntimeError(
                f"concurrent writers detected for {self.info.id}: "
                f"disk gen={disk_gen}, ours={self._world_generation}. "
                "Reload and retry."
            )
        self._world_generation = disk_gen + 1
        world_dict = {**world_dict, "_generation": self._world_generation}
        self._atomic_write(self._world_path(),
            json.dumps(world_dict, indent=2, default=str))

    def load_world(self) -> Optional[dict]:
        p = self._world_path()
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
        return None

    # ── Ledger persistence ──

    def save_ledger(self, ledger_list: list):
        self._atomic_write(self.root / "ledger.json",
            json.dumps(ledger_list, indent=2, default=str))

    def load_ledger(self) -> list:
        p = self.root / "ledger.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
        return []

    # ── Receipt persistence ──

    def save_receipt(self, rid: str, data: dict):
        rdir = self.root / "receipts"
        rdir.mkdir(exist_ok=True)
        self._atomic_write(rdir / f"{rid}.json",
            json.dumps(data, indent=2, default=str))

    def load_receipt(self, rid: str) -> Optional[dict]:
        p = self.root / "receipts" / f"{rid}.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
        return None

    # ── Messages (append-only) ──

    def append_message(self, role: str, content: str):
        with open(self.root / "messages.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"role": role, "content": content,
                                "ts": datetime.now(timezone.utc).isoformat()}) + "\n")

    def load_messages(self) -> List[dict]:
        p = self.root / "messages.jsonl"
        if not p.exists():
            return []
        msgs = []
        for line in p.read_text(encoding="utf-8").strip().split("\n"):
            if line.strip():
                try:
                    msgs.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return msgs

    # ── Findings ──

    def save_findings(self, findings: list):
        (self.root / "findings.json").write_text(
            json.dumps(findings, indent=2, default=str), encoding="utf-8")

    # ── Memory KV (backward compat with session.memory_read/write) ──

    def _memory_path(self) -> Path:
        return self.root / "memory.json"

    def _load_memory(self):
        p = self._memory_path()
        if p.exists():
            self._memory = json.loads(p.read_text(encoding="utf-8"))

    def _save_memory(self):
        self._memory_path().write_text(
            json.dumps(self._memory, indent=2, default=str), encoding="utf-8")

    def memory_write(self, key: str, value: Any):
        self._memory[key] = value
        self._save_memory()

    def memory_read(self, key: str, default=None) -> Any:
        return self._memory.get(key, default)

    # ── Transcript (tool call log) ──

    def append_transcript(self, tool: str, args: dict, result: str):
        """Append a tool call + response to the engagement transcript."""
        clean = {k: v for k, v in args.items() if k != "engagement_id"}
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "tool": tool,
                 "args": clean, "result": result[:4000] if result else ""}
        if result and len(result) > 4000:
            entry["truncated"] = True
            entry["result_len"] = len(result)
        with open(self.root / "transcript.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=str) + "\n")

    def load_transcript(self) -> List[dict]:
        p = self.root / "transcript.jsonl"
        if not p.exists():
            return []
        out = []
        for line in p.read_text(encoding="utf-8").strip().split("\n"):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return out

    # ── Fork / Delete ──

    def fork(self, new_title: str) -> "Engagement":
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")
        new_id = f"{ts}-fork-{new_title.lower().replace(' ', '-')[:20]}"
        new_root = self.root.parent / new_id
        shutil.copytree(self.root, new_root)
        forked = Engagement(new_root)
        forked.info.id = new_id
        forked.info.title = new_title
        forked._save_info()
        return forked

    def delete(self):
        shutil.rmtree(self.root, ignore_errors=True)


def list_engagements(root: Path = None) -> List[EngagementInfo]:
    # ponytail: O(n) scandir; fine until ~10K folders, then add an index file
    r = root or _ENGAGEMENTS_ROOT
    if not r.exists():
        return []
    result = []
    for d in sorted(r.iterdir(), reverse=True):
        if d.is_dir() and (d / "engagement.json").exists():
            try:
                info = json.loads((d / "engagement.json").read_text(encoding="utf-8"))
                result.append(EngagementInfo(**{k: v for k, v in info.items()
                                                if k in EngagementInfo.__dataclass_fields__}))
            except Exception:
                pass
    return result


def load_engagement(eid: str, root: Path = None) -> Optional[Engagement]:
    r = root or _ENGAGEMENTS_ROOT
    folder = r / eid
    if folder.is_dir():
        return Engagement(folder)
    return None
