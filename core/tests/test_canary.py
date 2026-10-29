from oriole_core.canary import mint_canary, mint_canary_with_nonce, verify_canary


def test_canary_roundtrip() -> None:
    tokens = mint_canary("secret", "sess-1", "web")
    assert verify_canary("secret", "sess-1", tokens.canary, tokens.nonce, "web")
    assert not verify_canary("secret", "sess-1", tokens.canary, tokens.nonce, "mcp")
    assert mint_canary_with_nonce("secret", "sess-1", tokens.nonce, "web") == tokens.canary
