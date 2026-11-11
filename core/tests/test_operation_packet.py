from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.packet import build_operation_packet

client = TestClient(app)


def test_build_operation_packet_keeps_full_ssh_command() -> None:
    cmd = "python -c " + ("A" * 3000)
    packet = build_operation_packet(
        ingress="ssh",
        event_type="ssh_command",
        ts="2026-11-11T02:00:00+08:00",
        session_id="sess",
        summary="ssh cmd",
        actor_hints={"ip": "203.0.113.10", "user": "deploy"},
        actor_ip="203.0.113.10",
        operation={"command": cmd, "command_full": cmd, "stdout": "ok\n", "cwd": "/home/deploy"},
        features={"command": cmd, "command_full": cmd, "stdout": "ok\n"},
    )
    assert packet["schema"] == "oriole-operation-packet-1"
    assert packet["detail"]["command"] == cmd
    assert packet["detail"]["command_truncated"] is False
    assert packet["detail"]["stdout"] == "ok\n"
    assert packet["actor"]["ip"] == "203.0.113.10"


def test_ingest_event_stores_operation_packet() -> None:
    s = client.post("/v1/sessions", json={"ingress": "ssh", "actor_ip": "198.51.100.20"}).json()
    long_cmd = "curl -s http://169.254.169.254/latest/meta-data/ && " + ("id; " * 200)
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "pkt-ssh-1",
            "session_id": s["session_id"],
            "ts": "2026-11-11T02:10:00+08:00",
            "ingress": "ssh",
            "type": "ssh_command",
            "canary": s["canary"],
            "summary": "ssh cmd: curl ...",
            "actor_hints": {"ip": "198.51.100.20", "user": "deploy"},
            "features": {
                "command": long_cmd,
                "command_full": long_cmd,
                "stdout": "uid=1000(deploy)\n",
                "cwd": "/home/deploy",
                "operation": {
                    "event_type": "ssh_command",
                    "command": long_cmd,
                    "command_full": long_cmd,
                    "stdout": "uid=1000(deploy)\n",
                    "cwd": "/home/deploy",
                    "username": "deploy",
                },
            },
        },
    )
    assert ev.status_code == 200
    body = ev.json()
    assert body["operation_packet"]["detail"]["command"] == long_cmd
    assert "uid=1000" in body["operation_packet"]["detail"]["stdout"]

    tl = client.get(f"/v1/sessions/{s['session_id']}/timeline").json()
    assert tl[0]["operation_packet"]["detail"]["command"] == long_cmd

    payload = client.get("/v1/events/pkt-ssh-1/payload").json()
    assert payload["operation_packet"]["detail"]["command"] == long_cmd
    assert payload["payload"]["operation_packet"]["detail"]["command"] == long_cmd
