from oriole_ssh.fs import fake_topology, run_command


def test_hosts_topology() -> None:
    out, _ = run_command("cat /etc/hosts", canary="abcd1234")
    assert "honeynet.invalid" in out
    assert "10.66" in out


def test_exit_sentinel() -> None:
    out, _ = run_command("exit")
    assert out == "__EXIT__"


def test_fake_topology_hostname() -> None:
    t = fake_topology("deadbeef")
    assert "deadbeef"[:8] in t["hostname"] or "oriole-jump" in t["hostname"]
