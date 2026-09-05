#!/usr/bin/env python3
"""
Configuration Management for Vexor

Manages configuration including:
- ***REMOVED*** credentials
- AWS Bedrock settings
- Default paths
- User preferences

Config locations:
- ~/.config/vexor/config.json - Main config
- ~/.config/vexor/tokens.json - Auth tokens (managed by ***REMOVED***)

Usage:
    config = Config.load()
    config.***REMOVED*** = "https://***REMOVED***"
    config.save()
"""

import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional, Dict, Any

# ============================================================================
# Default Paths
# ============================================================================

CONFIG_DIR = Path.home() / ".config" / "vexor"
CONFIG_FILE = CONFIG_DIR / "config.json"
TOKENS_FILE = CONFIG_DIR / "tokens.json"

# Default skill directory (relative to repo root)
DEFAULT_SKILL_DIR = Path(__file__).parent.parent / ".***REMOVED***" / "skill"

# Memory palace directory
***REMOVED*** = Path.home() / ".***REMOVED***" / "vexor"

# ============================================================================
# Configuration
# ============================================================================

@dataclass
class Config:
    """
    Configuration settings for Vexor.
    
    All fields have sensible defaults so the tool works out of the box.
    """
    
    # ***REMOVED*** settings
    ***REMOVED***: str = "https://***REMOVED******REMOVED***"
    ***REMOVED***: str = ""  # Set via /login command
    # Note: password is never stored, tokens are stored in tokens.json
    
    # Bedrock settings (legacy sbot_url kept for compatibility)
    sbot_url: str = ""  # Deprecated - using Bedrock directly
    sbot_timeout: int = 180  # seconds
    
    # Skill directory
    skill_dir: str = ""  # Empty = auto-detect
    
    # Memory/storage
    ***REMOVED***: str = ""  # Empty = default ~/.***REMOVED***/sbot-security
    default_project: str = "default"
    
    # Active testing settings
    pentest_rate_limit: float = 0  # requests per second (0 = unlimited)
    pentest_timeout: int = 30  # seconds per request
    pentest_max_skills: int = 20  # max skills to test per run
    pentest_verify_ssl: bool = True
    
    # Display settings
    color_output: bool = True
    verbose: bool = False
    
    # Saved targets (name -> target config)
    saved_targets: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    
    # ========================================================================
    # Computed Properties
    # ========================================================================
    
    @property
    def skill_path(self) -> Path:
        """Get the skill directory path."""
        if self.skill_dir:
            return Path(self.skill_dir)
        
        # Auto-detect: check relative to script, then common locations
        candidates = [
            DEFAULT_SKILL_DIR,
            Path.home() / "psec-ai-work-skills" / ".***REMOVED***" / "skill",
            Path("/opt/***REMOVED***"),
            Path.cwd() / ".***REMOVED***" / "skill",
        ]
        
        for candidate in candidates:
            if candidate.exists():
                return candidate
        
        return DEFAULT_SKILL_DIR
    
    @property
    def ***REMOVED***(self) -> Path:
        """Get the ***REMOVED*** directory path."""
        if self.***REMOVED***:
            return Path(self.***REMOVED***)
        return ***REMOVED***
    
    # ========================================================================
    # Save/Load
    # ========================================================================
    
    def save(self):
        """Save configuration to file."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        
        # Convert to dict, excluding computed properties
        data = {
            "***REMOVED***": self.***REMOVED***,
            "***REMOVED***": self.***REMOVED***,
            "sbot_url": self.sbot_url,
            "sbot_timeout": self.sbot_timeout,
            "skill_dir": self.skill_dir,
            "***REMOVED***": self.***REMOVED***,
            "default_project": self.default_project,
            "pentest_rate_limit": self.pentest_rate_limit,
            "pentest_timeout": self.pentest_timeout,
            "pentest_max_skills": self.pentest_max_skills,
            "pentest_verify_ssl": self.pentest_verify_ssl,
            "color_output": self.color_output,
            "verbose": self.verbose,
            "saved_targets": self.saved_targets,
        }
        
        with open(CONFIG_FILE, 'w') as f:
            json.dump(data, f, indent=2)
        
        # Secure the file
        os.chmod(CONFIG_FILE, 0o600)
    
    @classmethod
    def load(cls) -> "Config":
        """Load configuration from file."""
        config = cls()
        
        if CONFIG_FILE.exists():
            try:
                with open(CONFIG_FILE) as f:
                    data = json.load(f)
                
                # Update config with saved values
                for key, value in data.items():
                    if hasattr(config, key):
                        setattr(config, key, value)
                        
            except (json.JSONDecodeError, IOError):
                pass  # Use defaults
        
        return config
    
    # ========================================================================
    # Target Management
    # ========================================================================
    
    def save_target(self, name: str, target_config: Dict[str, Any]):
        """Save a target configuration for later use."""
        self.saved_targets[name] = target_config
        self.save()
    
    def get_target(self, name: str) -> Optional[Dict[str, Any]]:
        """Get a saved target configuration."""
        return self.saved_targets.get(name)
    
    def delete_target(self, name: str) -> bool:
        """Delete a saved target."""
        if name in self.saved_targets:
            del self.saved_targets[name]
            self.save()
            return True
        return False
    
    def list_targets(self) -> Dict[str, str]:
        """List saved targets with their URLs."""
        return {
            name: config.get("base_url", "")
            for name, config in self.saved_targets.items()
        }
    
    # ========================================================================
    # Display
    # ========================================================================
    
    def to_display_dict(self) -> Dict[str, Any]:
        """Get config as dict for display (hide sensitive values)."""
        return {
            "***REMOVED***": self.***REMOVED***,
            "***REMOVED***": self.***REMOVED*** or "(not set)",
            "sbot_url": self.sbot_url,
            "skill_dir": str(self.skill_path),
            "***REMOVED***": str(self.***REMOVED***),
            "default_project": self.default_project,
            "pentest_rate_limit": self.pentest_rate_limit,
            "pentest_max_skills": self.pentest_max_skills,
            "saved_targets": len(self.saved_targets),
        }


# ============================================================================
# Environment Variable Overrides
# ============================================================================

def get_config_with_env() -> Config:
    """
    Load config with environment variable overrides.
    
    Supported env vars:
    - ***REMOVED***
    - ***REMOVED***
    - SBOT_URL
    - SBOT_CHAT_SKILL_DIR
    - SBOT_CHAT_PROJECT
    """
    config = Config.load()
    
    if os.environ.get("***REMOVED***"):
        config.***REMOVED*** = os.environ["***REMOVED***"]
    
    if os.environ.get("***REMOVED***"):
        config.***REMOVED*** = os.environ["***REMOVED***"]
    
    if os.environ.get("SBOT_URL"):
        config.sbot_url = os.environ["SBOT_URL"]
    
    if os.environ.get("SBOT_CHAT_SKILL_DIR"):
        config.skill_dir = os.environ["SBOT_CHAT_SKILL_DIR"]
    
    if os.environ.get("SBOT_CHAT_PROJECT"):
        config.default_project = os.environ["SBOT_CHAT_PROJECT"]
    
    return config


# ============================================================================
# CLI for Testing
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Config CLI")
    parser.add_argument("command", choices=["show", "set", "reset"])
    parser.add_argument("--key", "-k", help="Config key to set")
    parser.add_argument("--value", "-v", help="Config value to set")
    
    args = parser.parse_args()
    
    config = Config.load()
    
    if args.command == "show":
        print("Current Configuration:")
        print("-" * 40)
        for key, value in config.to_display_dict().items():
            print(f"  {key}: {value}")
        print(f"\nConfig file: {CONFIG_FILE}")
        print(f"Skill dir exists: {config.skill_path.exists()}")
    
    elif args.command == "set":
        if not args.key or args.value is None:
            print("--key and --value required")
        elif hasattr(config, args.key):
            setattr(config, args.key, args.value)
            config.save()
            print(f"Set {args.key} = {args.value}")
        else:
            print(f"Unknown key: {args.key}")
    
    elif args.command == "reset":
        if CONFIG_FILE.exists():
            CONFIG_FILE.unlink()
            print("Config reset to defaults")
        else:
            print("No config file to reset")
