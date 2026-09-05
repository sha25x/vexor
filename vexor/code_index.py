#!/usr/bin/env python3
"""
Code Index for Vexor

Provides code access capabilities when Vexor is spawned in a target repository.
Automatically detects and indexes the codebase for:
- Code search (grep-like)
- File reading
- Symbol extraction
- Dependency analysis

Usage:
    # Vexor auto-detects when spawned in a repo
    code_index = CodeIndex(Path.cwd())
    
    # Search code
    results = code_index.search("password")
    
    # Read file
    content = code_index.read_file("src/auth.py")
    
    # Get file tree
    tree = code_index.get_tree()
"""

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict, Any, Set, Tuple

# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class SearchResult:
    """A single search result."""
    file_path: str
    line_number: int
    line_content: str
    match_start: int = 0
    match_end: int = 0
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file_path,
            "line": self.line_number,
            "content": self.line_content.strip(),
            "context_before": self.context_before,
            "context_after": self.context_after,
        }


@dataclass
class FileInfo:
    """Information about a file."""
    path: str
    language: str
    size_bytes: int
    line_count: int
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "language": self.language,
            "size": self.size_bytes,
            "lines": self.line_count,
        }


@dataclass 
class CodebaseStats:
    """Statistics about the codebase."""
    total_files: int = 0
    total_lines: int = 0
    by_language: Dict[str, int] = field(default_factory=dict)
    has_git: bool = False
    frameworks_detected: List[str] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)


# ============================================================================
# Language Detection
# ============================================================================

LANGUAGE_EXTENSIONS = {
    # Web
    ".py": "python",
    ".js": "javascript", 
    ".ts": "typescript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".vue": "vue",
    ".svelte": "svelte",
    
    # Backend
    ".java": "java",
    ".kt": "kotlin",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".scala": "scala",
    
    # Config
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".xml": "xml",
    ".env": "env",
    ".ini": "ini",
    
    # Web assets
    ".html": "html",
    ".css": "css",
    ".scss": "scss",
    ".less": "less",
    
    # Shell/DevOps
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".dockerfile": "dockerfile",
    ".tf": "terraform",
    
    # Data
    ".sql": "sql",
    ".graphql": "graphql",
    ".gql": "graphql",
    ".proto": "protobuf",
    
    # Docs
    ".md": "markdown",
    ".rst": "rst",
    ".txt": "text",
}

# Files to always ignore
IGNORE_PATTERNS = [
    "node_modules",
    "__pycache__",
    ".git",
    ".svn",
    ".hg",
    "venv",
    ".venv",
    "env",
    ".env",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
    "*.pyc",
    "*.pyo",
    "*.class",
    "*.o",
    "*.so",
    "*.dylib",
    "*.exe",
    "*.dll",
    "*.min.js",
    "*.min.css",
    "*.map",
    "package-lock.json",
    "yarn.lock",
    "Cargo.lock",
    "*.log",
    "*.tmp",
    ".DS_Store",
    "Thumbs.db",
]

# Security-sensitive patterns to highlight
SECURITY_PATTERNS = {
    "hardcoded_secret": [
        r'(?i)(password|secret|api_key|apikey|token|auth)\s*[=:]\s*["\'][^"\']{8,}["\']',
        r'(?i)bearer\s+[a-zA-Z0-9_\-\.]+',
        r'(?i)(aws|gcp|azure)_?(secret|key|token)',
    ],
    "sql_injection": [
        r'execute\s*\([^)]*%s',
        r'f"[^"]*SELECT[^"]*{',
        r'f"[^"]*INSERT[^"]*{',
        r'f"[^"]*UPDATE[^"]*{',
        r'f"[^"]*DELETE[^"]*{',
        r'\+\s*["\']?\s*SELECT',
    ],
    "command_injection": [
        r'os\.system\s*\(',
        r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True',
        r'eval\s*\(',
        r'exec\s*\(',
    ],
    "path_traversal": [
        r'open\s*\([^)]*\+',
        r'Path\s*\([^)]*\+',
        r'\.\./',
    ],
    "insecure_deserialization": [
        r'pickle\.loads?\s*\(',
        r'yaml\.load\s*\([^)]*Loader\s*=\s*yaml\.Loader',
        r'marshal\.loads?\s*\(',
    ],
    "weak_crypto": [
        r'(?i)md5\s*\(',
        r'(?i)sha1\s*\(',
        r'DES\.',
        r'RC4',
    ],
}


# ============================================================================
# Code Index
# ============================================================================

class CodeIndex:
    """
    Code indexing and search for Vexor.
    
    When Vexor is spawned in a repository folder, this class provides
    code access capabilities for AI-powered security analysis.
    """
    
    def __init__(self, root_path: Path = None, max_file_size: int = 1_000_000):
        """
        Initialize code index.
        
        Args:
            root_path: Root of the codebase (defaults to cwd)
            max_file_size: Max file size to index (default 1MB)
        """
        self.root = Path(root_path or Path.cwd()).resolve()
        self.max_file_size = max_file_size
        
        # Cached data
        self._files: Dict[str, FileInfo] = {}
        self._stats: Optional[CodebaseStats] = None
        self._indexed = False
        
        # Check if this looks like a code repository
        self.is_repo = self._detect_repository()
    
    def _detect_repository(self) -> bool:
        """Detect if current directory is a code repository."""
        indicators = [
            ".git",
            "package.json",
            "requirements.txt",
            "setup.py",
            "pyproject.toml",
            "Cargo.toml",
            "go.mod",
            "pom.xml",
            "build.gradle",
            "Gemfile",
            "composer.json",
            "Makefile",
            "CMakeLists.txt",
        ]
        
        for indicator in indicators:
            if (self.root / indicator).exists():
                return True
        
        # Check for source directories
        src_dirs = ["src", "lib", "app", "pkg", "internal", "cmd"]
        for src_dir in src_dirs:
            if (self.root / src_dir).is_dir():
                return True
        
        return False
    
    def _should_ignore(self, path: Path) -> bool:
        """Check if path should be ignored."""
        path_str = str(path)
        name = path.name
        
        for pattern in IGNORE_PATTERNS:
            if "*" in pattern:
                if fnmatch.fnmatch(name, pattern):
                    return True
            else:
                if pattern in path_str.split(os.sep):
                    return True
                if name == pattern:
                    return True
        
        return False
    
    def _get_language(self, path: Path) -> str:
        """Get language from file extension."""
        ext = path.suffix.lower()
        
        # Special cases
        if path.name.lower() == "dockerfile":
            return "dockerfile"
        if path.name.lower() == "makefile":
            return "makefile"
        if path.name.lower() == "jenkinsfile":
            return "groovy"
        
        return LANGUAGE_EXTENSIONS.get(ext, "unknown")
    
    def index(self, force: bool = False) -> CodebaseStats:
        """
        Index the codebase.
        
        Returns statistics about the indexed code.
        """
        if self._indexed and not force:
            return self._stats
        
        self._files = {}
        stats = CodebaseStats()
        stats.has_git = (self.root / ".git").exists()
        
        # Walk the directory tree
        for root, dirs, files in os.walk(self.root):
            root_path = Path(root)
            
            # Filter out ignored directories
            dirs[:] = [d for d in dirs if not self._should_ignore(root_path / d)]
            
            for filename in files:
                file_path = root_path / filename
                
                if self._should_ignore(file_path):
                    continue
                
                try:
                    size = file_path.stat().st_size
                    if size > self.max_file_size:
                        continue
                    
                    language = self._get_language(file_path)
                    if language == "unknown":
                        continue
                    
                    # Count lines
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            line_count = sum(1 for _ in f)
                    except:
                        line_count = 0
                    
                    rel_path = str(file_path.relative_to(self.root))
                    
                    self._files[rel_path] = FileInfo(
                        path=rel_path,
                        language=language,
                        size_bytes=size,
                        line_count=line_count,
                    )
                    
                    stats.total_files += 1
                    stats.total_lines += line_count
                    stats.by_language[language] = stats.by_language.get(language, 0) + 1
                    
                except (PermissionError, OSError):
                    continue
        
        # Detect frameworks
        stats.frameworks_detected = self._detect_frameworks()
        stats.entry_points = self._detect_entry_points()
        
        self._stats = stats
        self._indexed = True
        
        return stats
    
    def _detect_frameworks(self) -> List[str]:
        """Detect frameworks used in the codebase."""
        frameworks = []
        
        # Python
        if (self.root / "requirements.txt").exists():
            try:
                content = (self.root / "requirements.txt").read_text()
                if "django" in content.lower():
                    frameworks.append("Django")
                if "flask" in content.lower():
                    frameworks.append("Flask")
                if "fastapi" in content.lower():
                    frameworks.append("FastAPI")
                if "sqlalchemy" in content.lower():
                    frameworks.append("SQLAlchemy")
            except:
                pass
        
        # JavaScript/TypeScript
        if (self.root / "package.json").exists():
            try:
                content = (self.root / "package.json").read_text()
                pkg = json.loads(content)
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                
                if "react" in deps:
                    frameworks.append("React")
                if "vue" in deps:
                    frameworks.append("Vue")
                if "express" in deps:
                    frameworks.append("Express")
                if "next" in deps:
                    frameworks.append("Next.js")
                if "nestjs" in deps or "@nestjs/core" in deps:
                    frameworks.append("NestJS")
            except:
                pass
        
        # Java
        if (self.root / "pom.xml").exists():
            try:
                content = (self.root / "pom.xml").read_text()
                if "spring" in content.lower():
                    frameworks.append("Spring")
            except:
                pass
        
        # Go
        if (self.root / "go.mod").exists():
            try:
                content = (self.root / "go.mod").read_text()
                if "gin-gonic" in content:
                    frameworks.append("Gin")
                if "echo" in content:
                    frameworks.append("Echo")
            except:
                pass
        
        return frameworks
    
    def _detect_entry_points(self) -> List[str]:
        """Detect application entry points."""
        entry_points = []
        
        # Common entry point files
        candidates = [
            "main.py", "app.py", "server.py", "run.py",
            "main.go", "cmd/main.go",
            "index.js", "server.js", "app.js",
            "index.ts", "server.ts", "app.ts",
            "Main.java", "Application.java",
            "main.rs", "lib.rs",
        ]
        
        for candidate in candidates:
            if (self.root / candidate).exists():
                entry_points.append(candidate)
        
        # Check src directory
        src_dir = self.root / "src"
        if src_dir.exists():
            for candidate in ["main.py", "index.js", "index.ts", "main.go", "main.rs"]:
                if (src_dir / candidate).exists():
                    entry_points.append(f"src/{candidate}")
        
        return entry_points
    
    # ========================================================================
    # Search Operations
    # ========================================================================
    
    def search(
        self,
        pattern: str,
        file_pattern: str = None,
        case_sensitive: bool = False,
        max_results: int = 50,
        context_lines: int = 2,
    ) -> List[SearchResult]:
        """
        Search code for a pattern.
        
        Args:
            pattern: Regex pattern to search for
            file_pattern: Glob pattern for files (e.g., "*.py")
            case_sensitive: Whether search is case-sensitive
            max_results: Maximum results to return
            context_lines: Lines of context before/after match
        
        Returns:
            List of SearchResult objects
        """
        if not self._indexed:
            self.index()
        
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            regex = re.compile(pattern, flags)
        except re.error:
            # Fall back to literal search if regex is invalid
            regex = re.compile(re.escape(pattern), flags)
        
        results = []
        
        for rel_path, file_info in self._files.items():
            # Filter by file pattern
            if file_pattern and not fnmatch.fnmatch(rel_path, file_pattern):
                continue
            
            file_path = self.root / rel_path
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                
                for i, line in enumerate(lines):
                    match = regex.search(line)
                    if match:
                        # Get context
                        start = max(0, i - context_lines)
                        end = min(len(lines), i + context_lines + 1)
                        
                        result = SearchResult(
                            file_path=rel_path,
                            line_number=i + 1,
                            line_content=line,
                            match_start=match.start(),
                            match_end=match.end(),
                            context_before=[l.rstrip() for l in lines[start:i]],
                            context_after=[l.rstrip() for l in lines[i+1:end]],
                        )
                        results.append(result)
                        
                        if len(results) >= max_results:
                            return results
            
            except (PermissionError, OSError, UnicodeDecodeError):
                continue
        
        return results
    
    def search_security(self, category: str = None) -> Dict[str, List[SearchResult]]:
        """
        Search for security-sensitive patterns.
        
        Args:
            category: Specific category to search (e.g., "sql_injection")
                     If None, searches all categories.
        
        Returns:
            Dict mapping category to list of results
        """
        results = {}
        
        categories = [category] if category else SECURITY_PATTERNS.keys()
        
        for cat in categories:
            if cat not in SECURITY_PATTERNS:
                continue
            
            cat_results = []
            for pattern in SECURITY_PATTERNS[cat]:
                matches = self.search(pattern, max_results=20)
                cat_results.extend(matches)
            
            if cat_results:
                results[cat] = cat_results
        
        return results
    
    # ========================================================================
    # File Operations
    # ========================================================================
    
    def read_file(
        self,
        path: str,
        start_line: int = None,
        end_line: int = None,
    ) -> Optional[str]:
        """
        Read a file from the codebase.
        
        Args:
            path: Relative path to the file
            start_line: Starting line (1-indexed, inclusive)
            end_line: Ending line (1-indexed, inclusive)
        
        Returns:
            File content or None if not found
        """
        file_path = self.root / path
        
        if not file_path.exists():
            return None
        
        if not file_path.is_relative_to(self.root):
            return None  # Security: prevent path traversal
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                if start_line is None and end_line is None:
                    return f.read()
                
                lines = f.readlines()
                
                start = (start_line - 1) if start_line else 0
                end = end_line if end_line else len(lines)
                
                return ''.join(lines[start:end])
        
        except (PermissionError, OSError):
            return None
    
    def get_file_info(self, path: str) -> Optional[FileInfo]:
        """Get information about a specific file."""
        if not self._indexed:
            self.index()
        
        return self._files.get(path)
    
    def list_files(
        self,
        directory: str = "",
        language: str = None,
        recursive: bool = True,
    ) -> List[str]:
        """
        List files in the codebase.
        
        Args:
            directory: Directory to list (relative to root)
            language: Filter by language
            recursive: Whether to list recursively
        
        Returns:
            List of file paths
        """
        if not self._indexed:
            self.index()
        
        files = []
        
        for rel_path, file_info in self._files.items():
            # Filter by directory
            if directory:
                if recursive:
                    if not rel_path.startswith(directory):
                        continue
                else:
                    parent = str(Path(rel_path).parent)
                    if parent != directory and parent != directory.rstrip('/'):
                        continue
            
            # Filter by language
            if language and file_info.language != language:
                continue
            
            files.append(rel_path)
        
        return sorted(files)
    
    def get_tree(self, max_depth: int = 3) -> str:
        """
        Get a tree representation of the codebase.
        
        Returns:
            String representation of directory tree
        """
        if not self._indexed:
            self.index()
        
        # Build tree structure
        tree = {}
        for rel_path in self._files.keys():
            parts = Path(rel_path).parts
            current = tree
            for i, part in enumerate(parts):
                if i == len(parts) - 1:
                    # File
                    current[part] = None
                else:
                    # Directory
                    if part not in current:
                        current[part] = {}
                    current = current[part]
        
        # Render tree
        lines = [str(self.root.name) + "/"]
        self._render_tree(tree, lines, "", max_depth, 0)
        
        return '\n'.join(lines)
    
    def _render_tree(
        self,
        tree: Dict,
        lines: List[str],
        prefix: str,
        max_depth: int,
        current_depth: int,
    ):
        """Recursively render tree."""
        if current_depth >= max_depth:
            if tree:
                lines.append(f"{prefix}... ({len(tree)} more items)")
            return
        
        items = sorted(tree.items(), key=lambda x: (x[1] is not None, x[0]))
        
        for i, (name, subtree) in enumerate(items):
            is_last = i == len(items) - 1
            connector = "└── " if is_last else "├── "
            
            if subtree is None:
                # File
                lines.append(f"{prefix}{connector}{name}")
            else:
                # Directory
                lines.append(f"{prefix}{connector}{name}/")
                new_prefix = prefix + ("    " if is_last else "│   ")
                self._render_tree(subtree, lines, new_prefix, max_depth, current_depth + 1)
    
    # ========================================================================
    # Analysis Operations  
    # ========================================================================
    
    def find_references(self, symbol: str, max_results: int = 30) -> List[SearchResult]:
        """Find all references to a symbol (function, class, variable)."""
        # Search for the symbol with word boundaries
        pattern = rf'\b{re.escape(symbol)}\b'
        return self.search(pattern, max_results=max_results)
    
    def find_definitions(self, symbol: str) -> List[SearchResult]:
        """Find definition of a symbol."""
        # Common definition patterns by language
        patterns = [
            rf'def\s+{re.escape(symbol)}\s*\(',  # Python function
            rf'class\s+{re.escape(symbol)}\s*[:\(]',  # Python/JS class
            rf'function\s+{re.escape(symbol)}\s*\(',  # JS function
            rf'const\s+{re.escape(symbol)}\s*=',  # JS const
            rf'let\s+{re.escape(symbol)}\s*=',  # JS let
            rf'var\s+{re.escape(symbol)}\s*=',  # JS var
            rf'func\s+{re.escape(symbol)}\s*\(',  # Go function
            rf'type\s+{re.escape(symbol)}\s+',  # Go type
            rf'fn\s+{re.escape(symbol)}\s*[<\(]',  # Rust function
            rf'struct\s+{re.escape(symbol)}\s*',  # Rust/Go struct
        ]
        
        results = []
        for pattern in patterns:
            results.extend(self.search(pattern, max_results=10))
        
        return results
    
    def get_imports(self, file_path: str) -> List[str]:
        """Get imports/requires from a file."""
        content = self.read_file(file_path)
        if not content:
            return []
        
        imports = []
        
        # Python imports
        imports.extend(re.findall(r'^import\s+(\S+)', content, re.MULTILINE))
        imports.extend(re.findall(r'^from\s+(\S+)\s+import', content, re.MULTILINE))
        
        # JavaScript/TypeScript imports
        imports.extend(re.findall(r'import\s+.*?\s+from\s+["\']([^"\']+)["\']', content))
        imports.extend(re.findall(r'require\s*\(\s*["\']([^"\']+)["\']\s*\)', content))
        
        # Go imports
        imports.extend(re.findall(r'import\s+"([^"]+)"', content))
        imports.extend(re.findall(r'import\s+\w+\s+"([^"]+)"', content))
        
        return list(set(imports))
    
    def analyze_for_sast(self) -> Dict[str, Any]:
        """
        Analyze codebase for SAST-relevant information.
        
        Returns a summary useful for correlating with SAST findings.
        """
        if not self._indexed:
            self.index()
        
        analysis = {
            "stats": self._stats.__dict__ if self._stats else {},
            "security_hotspots": {},
            "entry_points": self._stats.entry_points if self._stats else [],
            "frameworks": self._stats.frameworks_detected if self._stats else [],
            "sensitive_files": [],
        }
        
        # Find security-sensitive patterns
        security_results = self.search_security()
        for category, results in security_results.items():
            analysis["security_hotspots"][category] = [
                {"file": r.file_path, "line": r.line_number, "content": r.line_content.strip()[:100]}
                for r in results[:10]
            ]
        
        # Find sensitive files
        sensitive_patterns = [
            "**/config*.py", "**/settings*.py",
            "**/.env*", "**/secrets*",
            "**/auth*.py", "**/auth*.js", "**/auth*.ts",
            "**/password*.py", "**/credentials*",
        ]
        
        for pattern in sensitive_patterns:
            for path in self._files.keys():
                if fnmatch.fnmatch(path, pattern):
                    analysis["sensitive_files"].append(path)
        
        return analysis


# ============================================================================
# CLI for testing
# ============================================================================

if __name__ == "__main__":
    import sys
    
    code_index = CodeIndex()
    
    if not code_index.is_repo:
        print("Not in a code repository")
        sys.exit(1)
    
    print(f"Indexing {code_index.root}...")
    stats = code_index.index()
    
    print(f"\nCodebase Statistics:")
    print(f"  Total files: {stats.total_files}")
    print(f"  Total lines: {stats.total_lines}")
    print(f"  Has git: {stats.has_git}")
    print(f"  Frameworks: {', '.join(stats.frameworks_detected) or 'none detected'}")
    print(f"  Entry points: {', '.join(stats.entry_points) or 'none detected'}")
    
    print(f"\nBy language:")
    for lang, count in sorted(stats.by_language.items(), key=lambda x: -x[1]):
        print(f"    {lang}: {count}")
    
    print(f"\nDirectory tree:")
    print(code_index.get_tree(max_depth=2))
    
    # Security scan
    print(f"\nSecurity hotspots:")
    hotspots = code_index.search_security()
    for category, results in hotspots.items():
        print(f"  {category}: {len(results)} potential issues")
        for r in results[:3]:
            print(f"    - {r.file_path}:{r.line_number}")
