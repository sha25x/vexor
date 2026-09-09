import unittest
from unittest.mock import AsyncMock

from vexor.app_async import cprint, set_output_listener
from vexor.vexor_tui import VexorTUI


class TestVexorTUI(unittest.IsolatedAsyncioTestCase):
    async def test_dashboard_mounts_and_receives_output(self):
        app = VexorTUI()
        app._init_vexor = AsyncMock()
        async with app.run_test():
            self.assertIsNotNone(app.query_one("#status-text"))
            self.assertIsNotNone(app.query_one("#cost-text"))
            self.assertIsNotNone(app.query_one("#event-log"))
            self.assertIsNotNone(app.query_one("#finding-list"))
            cprint(("green", "test event"))
            self.assertIn("test event", app.query_one("#event-log").lines[-1].text)
        self.assertIsNone(set_output_listener(None))
