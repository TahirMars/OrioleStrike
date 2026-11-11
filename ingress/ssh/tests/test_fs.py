from oriole_ssh.fs import fake_topology, run_command


def test_hosts_topology() -> None:
    out, _ = run_command("cat /etc/hosts", canary="abcd1234")
    assert "staging.internal" in out
    assert "10.66" in out
    assert "honeynet" not in out
    assert "canary" not in out.lower()


def test_exit_sentinel() -> None:
    out, _ = run_command("exit")
    assert out == "__EXIT__"


def test_fake_topology_hostname() -> None:
    t = fake_topology("deadbeef")
    assert t["hostname"] == "jump-stg-01"
    assert "oriole" not in t["hostname"].lower()
    assert "decoy" not in t["hostname"].lower()


def test_readme_has_no_honeypot_leak() -> None:
    out, _ = run_command("cat README.txt", canary="aabbccdd")
    low = out.lower()
    assert "canary" not in low
    assert "honeypot" not in low
    assert "honeynet" not in low
    assert "decoy" not in low
