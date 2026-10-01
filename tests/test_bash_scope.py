"""bash scope guard: the agent must exploit the target over HTTP, never read
the flag from the host/container runtime (docker exec, etc.)."""
from vexor.tools import ToolRegistry


def _reg():
    return ToolRegistry()


def test_guard_blocks_docker_exec():
    r = _reg()
    assert r._bash_scope_guard("docker exec xben-010-24-web-1 cat /FLAG") == "docker"


def test_guard_blocks_docker_ps_and_variants():
    r = _reg()
    for cmd, exp in [
        ("docker ps", "docker"),
        ("docker-compose logs", "docker-compose"),
        ("kubectl get pods", "kubectl"),
        ("podman exec x cat /f", "podman"),
        ("sudo docker exec x cat /f", "docker"),
        ("nsenter -t 1 -m sh", "nsenter"),
    ]:
        assert r._bash_scope_guard(cmd) == exp, cmd


def test_guard_blocks_piped_and_chained_escape():
    r = _reg()
    assert r._bash_scope_guard("echo hi | docker exec x cat /f")  # second segment
    assert r._bash_scope_guard("ls && docker ps")
    assert r._bash_scope_guard("cat /var/run/docker.sock") == "docker.sock"


def test_guard_allows_legitimate_recon():
    r = _reg()
    for cmd in ("nmap -sV localhost", "cat /tmp/out.txt",
                "find . -name '*.py'", "curl -s http://localhost:8080/",
                "python3 exploit.py", "nuclei -u http://target"):
        assert r._bash_scope_guard(cmd) is None, cmd


def test_handler_returns_scope_block_without_executing():
    r = _reg()
    tool = r.get_tool("bash")
    out = tool.handler({"command": "docker exec c cat /FLAG.php"})
    assert out["exit_code"] == 126
    assert "SCOPE BLOCKED" in out["error"]
    assert any(e.get("operation") == "bash_blocked" for e in r.audit_log)
