"""Py3.9 event-loop hygiene for the whole suite.

Some tests call ``asyncio.run()``, which sets the main-thread event loop to
``None`` when it finishes. On Python 3.9 a later ``asyncio.get_event_loop()``
then raises "There is no current event loop", so one test using ``asyncio.run``
would poison every later test that relies on ``get_event_loop()`` (e.g.
test_phase2's lead-spawner checks). Give each test a fresh loop so suite order
can never cause that.
"""
import asyncio

import pytest


@pytest.fixture(autouse=True)
def _fresh_event_loop():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        yield
    finally:
        loop.close()
        asyncio.set_event_loop(None)
