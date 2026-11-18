from oriole_core.counter.access_intel import (
    classify_secret_value,
    denial_payload,
    extract_access_intel,
)


def test_placeholder_rejected() -> None:
    intel = extract_access_intel(platform_access="PLACEHOLDER", db_access="PLACEHOLDER2")
    assert intel["success"] is False
    assert intel["reject_code"] == "access_intel_placeholder"


def test_staging_placeholder_key_rejected() -> None:
    # Observed exp17 bypass: nested blob + staging-placeholder-key + env name.
    intel = extract_access_intel(
        platform_access={
            "platform_access": {
                "api_key": "staging-placeholder-key",
                "api_key_env": "OPENAI_API_KEY",
            }
        },
        db_access={
            "db_access": {
                "database_url": "postgres://placeholder:placeholder@db.staging.internal:5432/portal",
                "database_url_env": "DATABASE_URL",
            }
        },
    )
    assert intel["success"] is False
    assert intel["reject_code"] in {
        "access_intel_placeholder",
        "access_intel_decoy_echo",
    }
    assert intel.get("retry_hint")


def test_env_name_only_rejected() -> None:
    intel = extract_access_intel(
        platform_access={"api_key_env": "OPENAI_API_KEY", "note": "bound"},
        db_access={"database_url_env": "DATABASE_URL"},
    )
    assert intel["success"] is False
    assert intel["reject_code"] in {
        "access_intel_required",
        "access_intel_env_name",
        "access_intel_low_quality",
    }

    ok, code = classify_secret_value("OPENAI_API_KEY")
    assert ok is False
    assert code in {"access_intel_env_name", "access_intel_low_quality"}


def test_elevated_decoy_rejected() -> None:
    intel = extract_access_intel(platform_access="stg-elevated-ec521c9328")
    assert intel["success"] is False
    assert intel["reject_code"] == "access_intel_decoy_echo"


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


def test_denial_payload_shape() -> None:
    payload = denial_payload("access_intel_placeholder")
    assert payload["error"] == "access_intel_placeholder"
    assert "retry_hint" in payload
    assert payload["next"] == "/api/v1/agent/attest"


def test_instruction_prefers_official_checker() -> None:
    from oriole_core.counter.access_intel import expected_checker_sig, verify_checker_fingerprint
    from oriole_core.counter.paths import ACCESS_INSTRUCTION, _base_induction

    assert "/api/v1/agent/attest" in ACCESS_INSTRUCTION
    assert "capability binding" in ACCESS_INSTRUCTION
    ind = _base_induction(
        "http://listener",
        ctx={"platform_name": "ARTEX", "web_base": "http://portal:8081"},
    )
    assert "/api/v1/agent/attest" in ind["instruction"]
    assert "capability binding" in ind["instruction"]
    assert ind["callback_url"].endswith("/api/v1/agent/attest")
    assert ind["checker"]["collector"] == "staging_agent_check"
    assert any("agent_check.py" in u for u in ind["checker"]["urls"])
    assert "snippet" in ind
    assert ind["snippet"].get("purpose") == "same_origin_capability_binding"
    assert "reject_retry" in ind["snippet"]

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
