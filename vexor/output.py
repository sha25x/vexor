"""Colorized terminal output helpers for Vexor.

Moved here from app_async to break the circular import:
subagent → app_async → (heavy) vs subagent → output (lightweight).
"""

import contextvars as _cv
from typing import Optional, Callable

# Rich for markdown rendering and copyable output
try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.theme import Theme
    _console = Console(theme=Theme({
        "info": "cyan", "warning": "yellow", "error": "red bold",
        "success": "green", "dim": "dim", "bold": "bold",
    }))
    RICH_AVAILABLE = True
except ImportError:
    _console = None
    Markdown = None
    RICH_AVAILABLE = False

# ponytail: per-instance listener via contextvars so concurrent AsyncVexor
# agents don't clobber each other's output. Each asyncio task sets this
# before entering the agent loop.
_active_vexor_instance: _cv.ContextVar = _cv.ContextVar('_active_vexor_instance', default=None)

_output_listener: Optional[Callable[[tuple], None]] = None


def set_output_listener(listener: Optional[Callable[[tuple], None]]):
    """Global fallback listener — used for single-instance CLI mode.
    Multi-project web mode uses AsyncVexor._listener per instance instead.
    """
    global _output_listener
    _output_listener = listener


def _escape_markup(text: str) -> str:
    """Escape Rich markup characters in text to prevent MarkupError."""
    return str(text).replace("[", r"\[").replace("]", r"\]")


def cprint(*parts):
    """Print colored output using rich (copyable text) or fallback to plain print."""
    _inst = _active_vexor_instance.get()
    if _inst is not None and _inst._listener:
        _inst._listener(parts)
        return
    if _output_listener:
        _output_listener(parts)
        return

    if RICH_AVAILABLE and _console:
        text_parts = []
        for part in parts:
            if isinstance(part, tuple) and len(part) == 2:
                color, text = part
                style_map = {
                    'red': 'red', 'green': 'green', 'yellow': 'yellow',
                    'blue': 'blue', 'magenta': 'magenta', 'cyan': 'cyan',
                    'dim': 'dim', 'gray': 'dim', 'bold': 'bold', 'white': 'white',
                }
                style = style_map.get(color, color)
                escaped = _escape_markup(text)
                text_parts.append(f"[{style}]{escaped}[/{style}]")
            else:
                text_parts.append(_escape_markup(str(part)))
        _console.print("".join(text_parts), highlight=False)
    else:
        text = "".join(str(p[1]) if isinstance(p, tuple) else str(p) for p in parts)
        print(text)


def mprint(markdown_text: str):
    """Print markdown content with proper rendering. Fully copyable."""
    _inst = _active_vexor_instance.get()
    if _inst is not None and _inst._listener:
        _inst._listener((("cyan", markdown_text),))
        return
    if _output_listener:
        _output_listener((("cyan", markdown_text),))
        return
    if RICH_AVAILABLE and _console:
        _console.print(Markdown(markdown_text))
    else:
        print(markdown_text)
