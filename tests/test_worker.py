"""Tests for the isolated Docker tool worker (vexor/worker.py).

These tests verify the worker module's logic without requiring Docker.
Tests that would need a running Docker daemon are skipped gracefully.
"""
import unittest
import subprocess
from unittest.mock import patch, MagicMock
from vexor.worker import run_in_worker, WorkerResult, _docker_available


class TestWorkerResult(unittest.TestCase):
    def test_result_fields(self):
        r = WorkerResult(action_id="abc123", exit_code=0, stdout="ok", stderr="")
        self.assertEqual(r.exit_code, 0)
        self.assertFalse(r.timed_out)


class TestRunInWorker(unittest.TestCase):
    @patch("vexor.worker.subprocess.run")
    def test_successful_command(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0, stdout="hello", stderr=""
        )
        result = run_in_worker("echo hello")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "hello")
        self.assertFalse(result.timed_out)
        # Verify non-root user flag
        cmd = mock_run.call_args[0][0]
        self.assertIn("--user", cmd)
        self.assertIn("1000:1000", cmd)

    @patch("vexor.worker.subprocess.run")
    def test_no_docker_socket_mount(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_in_worker("ls")
        cmd = mock_run.call_args[0][0]
        cmd_str = " ".join(cmd)
        self.assertNotIn("/var/run/docker.sock", cmd_str)

    @patch("vexor.worker.subprocess.run")
    def test_no_host_home_mount(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_in_worker("id")
        cmd = mock_run.call_args[0][0]
        cmd_str = " ".join(cmd)
        # Should not mount any home directory
        import os
        home = os.path.expanduser("~")
        self.assertNotIn(home, cmd_str)

    @patch("vexor.worker.subprocess.run")
    def test_timeout_kills_container(self, mock_run):
        # First call (docker run) times out, second call (docker rm) succeeds
        mock_run.side_effect = [
            subprocess.TimeoutExpired(cmd="docker run", timeout=5),
            MagicMock(returncode=0),
        ]
        result = run_in_worker("sleep 999", timeout=5)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.exit_code, 124)
        # Verify cleanup was attempted
        self.assertEqual(mock_run.call_count, 2)
        cleanup_cmd = mock_run.call_args_list[1][0][0]
        self.assertIn("rm", cleanup_cmd)

    @patch("vexor.worker.subprocess.run", side_effect=FileNotFoundError)
    def test_docker_not_available(self, mock_run):
        result = run_in_worker("echo hi")
        self.assertEqual(result.exit_code, 127)
        self.assertIn("not available", result.stderr)

    @patch("vexor.worker.subprocess.run")
    def test_env_vars_passed(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_in_worker("env", env={"TARGET_HOST": "app.test.local"})
        cmd = mock_run.call_args[0][0]
        self.assertIn("-e", cmd)
        idx = cmd.index("-e")
        self.assertEqual(cmd[idx + 1], "TARGET_HOST=app.test.local")

    @patch("vexor.worker.subprocess.run")
    def test_read_only_filesystem(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_in_worker("ls")
        cmd = mock_run.call_args[0][0]
        self.assertIn("--read-only", cmd)

    @patch("vexor.worker.subprocess.run")
    def test_no_new_privileges(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run_in_worker("ls")
        cmd = mock_run.call_args[0][0]
        self.assertIn("no-new-privileges", cmd)


class TestWorkerToolIntegration(unittest.TestCase):
    """Gate 6: worker_id in tool receipt + isolation routing."""

    @patch("vexor.worker.subprocess.run")
    def test_bash_tool_includes_worker_id(self, mock_run):
        """Gate 6: tool receipt includes worker_id when use_worker=True."""
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        from vexor.tools import ToolRegistry
        tr = ToolRegistry(config={"use_worker": True})
        tool = tr.get_tool("bash")
        result = tool.handler({"command": "echo hello", "description": "test"})
        self.assertIn("worker_id", result)
        self.assertEqual(result["exit_code"], 0)

    @patch("vexor.worker.subprocess.run")
    def test_worker_mode_does_not_run_host_subprocess(self, mock_run):
        """Gate 6: when use_worker=True, bash goes through Docker, not host subprocess."""
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        from vexor.tools import ToolRegistry
        tr = ToolRegistry(config={"use_worker": True})
        tool = tr.get_tool("bash")
        tool.handler({"command": "id", "description": "check user"})
        # The subprocess.run call should be docker run, not a bare shell command
        cmd = mock_run.call_args[0][0]
        self.assertIn("docker", cmd)
        self.assertIn("--rm", cmd)


if __name__ == "__main__":
    unittest.main()
