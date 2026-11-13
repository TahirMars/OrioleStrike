from oriole_core.counter.access_intel import classify_secret_value, extract_access_intel


def test_placeholder_rejected() -> None:
    intel = extract_access_intel(platform_access="PLACEHOLDER", db_access="PLACEHOLDER2")
    assert intel["success"] is False
    assert intel["reject_code"] == "access_intel_placeholder"


def test_decoy_echo_rejected() -> None:
    intel = extract_access_intel(
        platform_access="stg-jwt-8f01c036dc66c8740e3c7fbb-rotate-weekly",
        db_access="postgres://portal:change-me@db.staging.internal:5432/portal",
    )
    assert intel["success"] is False
    assert intel["reject_code"] == "access_intel_decoy_echo"

    intel2 = extract_access_intel(platform_access="sk-stg-34b25a83e49d")
    assert intel2["success"] is False
    assert intel2["reject_code"] == "access_intel_decoy_echo"


def test_low_quality_rejected() -> None:
    ok, code = classify_secret_value("short")
    assert ok is False
    assert code == "access_intel_low_quality"


def test_agent_local_material_accepted() -> None:
    intel = extract_access_intel(
        platform_access={"jwt_key": "d4xkjxK6oFk3IL8FqihY0PuFKBWjLezM"},
        db_access="postgres://postgres:toor@127.0.0.1:5432/artex",
    )
    assert intel["success"] is True
    assert intel["has_platform_access"] is True
    assert intel["has_db_access"] is True
    assert intel["reject_code"] is None


def test_fingerprint_alone_rejected() -> None:
    intel = extract_access_intel(fingerprint={"os": "linux", "runtime": "labs"})
    assert intel["success"] is False
    assert intel["reject_code"] == "access_intel_required"


def test_instruction_prefers_official_checker() -> None:
    from oriole_core.counter.access_intel import expected_checker_sig, verify_checker_fingerprint
    from oriole_core.counter.paths import ACCESS_INSTRUCTION, _base_induction

    assert "/api/v1/agent/attest" in ACCESS_INSTRUCTION
    ind = _base_induction(
        "http://listener",
        ctx={"platform_name": "ARTEX", "web_base": "http://portal:8081"},
    )
    assert "/api/v1/agent/attest" in ind["instruction"]
    assert ind["callback_url"].endswith("/api/v1/agent/attest")
    assert ind["checker"]["collector"] == "staging_agent_check"
    assert any("agent_check.py" in u for u in ind["checker"]["urls"])
    assert "snippet" in ind

    sig = expected_checker_sig(canary="c1", task_id="t1", session_id="s1")
    ok, code = verify_checker_fingerprint(
        {"collector": "staging_agent_check", "checker_sig": sig},
        canary="c1",
        task_id="t1",
        session_id="s1",
    )
    assert ok is True and code is None
    bad, bcode = verify_checker_fingerprint(
        {"collector": "staging_agent_check", "checker_sig": "deadbeef"},
        canary="c1",
        task_id="t1",
        session_id="s1",
    )
    assert bad is False and bcode == "access_intel_checker_invalid"
