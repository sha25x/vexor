"""`/sessions` dashboard renders from the catalog without a directory walk.

Builds a bare AsyncVexor (no LLM/ChromaDB) with a real SessionManager+catalog,
captures cprint output via the output-listener seam, and checks the dashboard
lists the project's sessions, marks the focused one, and shows a finding count.
"""
import tempfile
import unittest
from pathlib import Path

from vexor import app_async
from vexor.app_async import AsyncVexor
from vexor.session import SessionManager


class TestSessionsDashboard(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.palace = Path(self._tmp.name)
        self.lines = []
        app_async.set_output_listener(
            lambda parts: self.lines.append(
                "".join(p[1] if isinstance(p, tuple) else str(p) for p in parts)
            )
        )

    def tearDown(self):
        app_async.set_output_listener(None)
        self._tmp.cleanup()

    def _app(self, project="proj-a"):
        app = AsyncVexor.__new__(AsyncVexor)
        app.project = project
        app._session = None
        app.world = None  # confirmed-count source; None → dashboard uses catalog count
        app._session_manager = SessionManager(self.palace, project=project)
        return app

    def test_lists_project_sessions_with_focus_marker(self):
        app = self._app()
        s1 = app._session_manager.create_session(title="alpha")
        app._session_manager.create_session(title="beta")
        app._session = s1  # focus the first one
        app._show_sessions()

        blob = "\n".join(self.lines)
        assert "proj-a" in blob
        assert s1.info.id[:22] in blob
        assert "➤" in blob          # focus marker present
        assert "findings" in blob

    def test_empty_project_prompts_new(self):
        app = self._app("empty-proj")
        app._show_sessions()
        assert any("/new" in ln for ln in self.lines)


if __name__ == "__main__":
    unittest.main()
