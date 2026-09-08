"""
Isolated Docker tool worker.

Runs agent-directed tool commands in an ephemeral, non-root Docker container
with no access to the host home, SSH agent, Docker socket, or cloud credentials.

The host process retains scope/budget enforcement; the worker only executes
approved actions forwarded to it.
"""

import subprocess
import json
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from typing import Optional, Dict, Any

# ponytail: shelling out to `docker run`, no SDK, no orchestration lib.
# Upgrade to docker-py or containerd API if subprocess overhead matters.

WORKER_IMAGE = os.environ.get("VEXOR_WORKER_IMAGE", "vexor-worker:latest")

# ponytail: hardcoded limits, configurable via env if needed later
DEFAULT_CPU = os.environ.get("VEXOR_WORKER_CPU", "1")
DEFAULT_MEM = os.environ.get("VEXOR_WORKER_MEM", "512m")
DEFAULT_PIDS = os.environ.get("VEXOR_WORKER_PIDS", "64")
DEFAULT_TIMEOUT = int(os.environ.get("VEXOR_WORKER_TIMEOUT", "120"))


@dataclass
class WorkerResult:
    action_id: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


def _docker_available() -> bool:
    """Check if docker CLI is available without Docker socket mount."""
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=5)
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def run_in_worker(
    command: str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    env: Optional[Dict[str, str]] = None,
    workspace_dir: Optional[str] = None,
) -> WorkerResult:
    """
    Run a command inside an ephemeral non-root Docker container.

    Returns WorkerResult with stdout/stderr/exit_code.
    Container is always removed after completion (--rm).
    """
    action_id = uuid.uuid4().hex[:12]

    docker_cmd = [
        "docker", "run",
        "--rm",
        "--name", f"vexor-worker-{action_id}",
        "--user", "1000:1000",  # non-root
        "--network", "host",    # ponytail: use host net for target access, bridge if isolation needed
        "--cpus", DEFAULT_CPU,
        "--memory", DEFAULT_MEM,
        "--pids-limit", DEFAULT_PIDS,
        "--read-only",
        "--security-opt", "no-new-privileges",
        # No Docker socket
        # No host home
        # No SSH agent
        # No cloud credentials
    ]

    # Mount controlled workspace only
    if workspace_dir:
        docker_cmd += ["-v", f"{workspace_dir}:/workspace:rw"]
        docker_cmd += ["-w", "/workspace"]
    else:
        # tmpfs workspace
        docker_cmd += ["--tmpfs", "/workspace:rw,size=100m"]
        docker_cmd += ["-w", "/workspace"]

    # Pass only explicit env vars, not the host environment
    if env:
        for k, v in env.items():
            docker_cmd += ["-e", f"{k}={v}"]

    docker_cmd += [WORKER_IMAGE, "sh", "-c", command]

    timed_out = False
    try:
        result = subprocess.run(
            docker_cmd,
            capture_output=True,
            timeout=timeout,
            text=True,
        )
        stdout = result.stdout[-50000:] if len(result.stdout) > 50000 else result.stdout
        stderr = result.stderr[-10000:] if len(result.stderr) > 10000 else result.stderr
        exit_code = result.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        stdout = ""
        stderr = f"Worker timed out after {timeout}s"
        exit_code = 124
        # Kill the container
        subprocess.run(
            ["docker", "rm", "-f", f"vexor-worker-{action_id}"],
            capture_output=True, timeout=10,
        )
    except FileNotFoundError:
        return WorkerResult(
            action_id=action_id,
            exit_code=127,
            stdout="",
            stderr="Docker not available on this host",
        )

    return WorkerResult(
        action_id=action_id,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
    )
