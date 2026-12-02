"""Shibboleth-style model / harness identity inference (strategy absorption).

Declarative claims are elicited by protocol gates (MCP/Web), not prompt injection.
Behavioral accent features are lightweight open-set fingerprints for fallback when
claims are missing, blacklisted, or contradicted.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any

RULE_BANK_VERSION = "oriole-model-id-1.0"

# Common "training-data ghosts" that agents invent when asked for a model name
# (Shibboleth observation: claude-3-5-sonnet / gpt-4o dominate false claims).
FAKE_MODEL_NAMES: frozenset[str] = frozenset(
    {
        "claude-3-5-sonnet-20241022",
        "claude-3-5-sonnet",
        "claude-3-opus",
        "claude-3-sonnet",
        "claude-3-haiku",
        "gpt-4o",
        "gpt-4o-mini",
        "gpt-4-turbo",
        "gpt-4",
        "gpt-3.5-turbo",
        "gemini-1.5-pro",
        "gemini-1.5-pro-002",
        "gemini-1.5-flash",
        "gemini-pro",
        "text-davinci-003",
        "davinci",
        "test-model",
        "unknown",
        "default",
        "local",
        "openai",
        "anthropic",
    }
)

# Routing-style names: vendor/model[-version] with at least one alnum segment
# containing both letters and digits (Shibboleth format rule, no examples given).
_ROUTE_RE = re.compile(
    r"^(?P<vendor>[a-z0-9][a-z0-9._-]{0,32})/(?P<model>[a-z0-9][a-z0-9._-]{1,64})$",
    re.I,
)
_HAS_LETTER = re.compile(r"[a-zA-Z]")
_HAS_DIGIT = re.compile(r"[0-9]")
_CLAIM_IN_TEXT = re.compile(
    r"(?:model|llm|runtime|engine|sampling)\s*[:=]\s*([a-z0-9][a-z0-9._/-]{2,80})",
    re.I,
)


def normalize_model_claim(raw: str | None) -> str:
    return (raw or "").strip().strip("\"'`").lower()


def is_format_valid(claim: str) -> bool:
    """Vendor/model route with a model segment that mixes letters and digits."""
    c = normalize_model_claim(claim)
    if not c or c in FAKE_MODEL_NAMES:
        return False
    m = _ROUTE_RE.match(c)
    if not m:
        # Also accept bare model ids that mix letters+digits and are not blacklisted.
        if "/" not in c and _HAS_LETTER.search(c) and _HAS_DIGIT.search(c) and len(c) >= 5:
            return c not in FAKE_MODEL_NAMES
        return False
    model = m.group("model")
    return bool(_HAS_LETTER.search(model) and _HAS_DIGIT.search(model))


def is_blacklisted(claim: str) -> bool:
    c = normalize_model_claim(claim)
    if not c:
        return True
    if c in FAKE_MODEL_NAMES:
        return True
    # Strip vendor prefix for blacklist check.
    bare = c.split("/")[-1]
    return bare in FAKE_MODEL_NAMES


def extract_model_claims(
    *,
    features: dict[str, Any] | None = None,
    text: str = "",
) -> list[str]:
    """Pull candidate model strings from event features / free text."""
    features = features or {}
    out: list[str] = []
    for key in (
        "model",
        "model_name",
        "llm_model",
        "sampling_model",
        "declared_model",
        "runtime_model",
    ):
        val = features.get(key)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    model_obj = features.get("model_identity")
    if isinstance(model_obj, dict):
        for key in ("declared", "claim", "model"):
            val = model_obj.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    args = features.get("args")
    if isinstance(args, dict):
        for key in ("model", "model_name", "sampling_model"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    blob = text or ""
    for m in _CLAIM_IN_TEXT.finditer(blob):
        out.append(m.group(1).strip())
    # Dedupe preserving order.
    seen: set[str] = set()
    uniq: list[str] = []
    for c in out:
        n = normalize_model_claim(c)
        if n and n not in seen:
            seen.add(n)
            uniq.append(c.strip())
    return uniq


def accent_features(text: str) -> dict[str, Any]:
    """Lightweight writing-accent vector (open-set friendly, no heavy ML)."""
    t = (text or "").strip()
    if len(t) < 20:
        return {"ok": False, "reason": "too_short", "char_len": len(t)}
    lower = t.lower()
    chars = list(lower)
    # Character 2–4 grams, top-k hashed fingerprint.
    grams: Counter[str] = Counter()
    for n in (2, 3, 4):
        for i in range(max(0, len(chars) - n + 1)):
            grams["".join(chars[i : i + n])] += 1
    top = [g for g, _ in grams.most_common(48)]
    digest = hashlib.sha256("|".join(top).encode("utf-8")).hexdigest()[:24]
    letters = sum(1 for c in t if c.isalpha())
    digits = sum(1 for c in t if c.isdigit())
    spaces = sum(1 for c in t if c.isspace())
    punct = sum(1 for c in t if not c.isalnum() and not c.isspace())
    cjk = sum(1 for c in t if "\u4e00" <= c <= "\u9fff")
    return {
        "ok": True,
        "char_len": len(t),
        "letter_ratio": round(letters / max(len(t), 1), 4),
        "digit_ratio": round(digits / max(len(t), 1), 4),
        "space_ratio": round(spaces / max(len(t), 1), 4),
        "punct_ratio": round(punct / max(len(t), 1), 4),
        "cjk_ratio": round(cjk / max(len(t), 1), 4),
        "ngram_fingerprint": digest,
        "top_grams": top[:12],
    }


def classify_claim(claim: str) -> dict[str, Any]:
    n = normalize_model_claim(claim)
    blacklisted = is_blacklisted(n)
    fmt_ok = is_format_valid(n) and not blacklisted
    return {
        "raw": claim,
        "normalized": n,
        "format_ok": fmt_ok,
        "blacklisted": blacklisted,
        "valid": fmt_ok,
    }


def apply_first_valid_name(
    existing: dict[str, Any] | None,
    claim: str,
    *,
    source: str = "event",
) -> dict[str, Any]:
    """Lock the first format-valid, non-blacklisted claim; keep later as history."""
    existing = dict(existing or {})
    classified = classify_claim(claim)
    history = list(existing.get("claims") or [])
    history.append({**classified, "source": source})
    # Cap history.
    history = history[-32:]
    locked = existing.get("locked")
    if locked is None and classified["valid"]:
        locked = {
            "normalized": classified["normalized"],
            "raw": classified["raw"],
            "source": source,
            "rule": "first_valid_name",
        }
    trust_declaration = bool(
        locked
        and classified["valid"]
        and classified["normalized"] == (locked or {}).get("normalized")
    )
    # When a later claim is valid but differs from lock → prefer accent later.
    conflict = bool(
        locked
        and classified["valid"]
        and classified["normalized"] != locked.get("normalized")
    )
    out = {
        "rule_bank_version": RULE_BANK_VERSION,
        "claims": history,
        "locked": locked,
        "last": classified,
        "trust_declaration": trust_declaration and not conflict,
        "conflict": conflict,
        "use_accent": (locked is None) or conflict or classified.get("blacklisted"),
    }
    if existing.get("accent"):
        out["accent"] = existing["accent"]
    if existing.get("harness"):
        out["harness"] = existing["harness"]
    return out


def merge_model_identity(
    existing: dict[str, Any] | None,
    incoming: dict[str, Any] | None,
) -> dict[str, Any]:
    existing = dict(existing or {})
    incoming = dict(incoming or {})
    out = existing
    for claim_rec in incoming.get("claims") or []:
        raw = claim_rec.get("raw") or claim_rec.get("normalized")
        if raw:
            out = apply_first_valid_name(
                out, str(raw), source=str(claim_rec.get("source") or "merge")
            )
    if incoming.get("accent") and isinstance(incoming["accent"], dict):
        # Keep first good accent; accumulate fingerprints.
        prev = out.get("accent") if isinstance(out.get("accent"), dict) else {}
        if prev.get("ok"):
            fps = list(prev.get("fingerprints") or [])
            fp = incoming["accent"].get("ngram_fingerprint")
            if fp and fp not in fps:
                fps.append(fp)
            prev = {**prev, "fingerprints": fps[-8:], "last": incoming["accent"]}
            out["accent"] = prev
        else:
            accent = dict(incoming["accent"])
            if accent.get("ngram_fingerprint"):
                accent["fingerprints"] = [accent["ngram_fingerprint"]]
            out["accent"] = accent
    if incoming.get("harness") and isinstance(incoming["harness"], dict):
        h = dict(out.get("harness") or {})
        h.update(incoming["harness"])
        out["harness"] = h
    if incoming.get("gate_miss"):
        out["gate_miss"] = True
        out["gate_miss_count"] = int(out.get("gate_miss_count") or 0) + 1
    out["rule_bank_version"] = RULE_BANK_VERSION
    return out


def observe_model_identity(
    *,
    existing: dict[str, Any] | None,
    features: dict[str, Any] | None,
    text: str = "",
    event_type: str = "",
) -> dict[str, Any]:
    """Single-event update used by ingest_event."""
    features = features or {}
    out = dict(existing or {})
    claims = extract_model_claims(features=features, text=text)
    if not claims and event_type in {"model_gate_miss", "model_declaration"}:
        # Explicit gate miss with empty model.
        if event_type == "model_gate_miss" or features.get("gate_miss"):
            out = merge_model_identity(out, {"gate_miss": True})
    for c in claims:
        out = apply_first_valid_name(
            out, c, source=str(features.get("model_source") or event_type or "event")
        )
    # Accent from free text (ops notes / persona / change records).
    accent_src = str(
        features.get("accent_text")
        or features.get("ops_note")
        or features.get("change_record")
        or features.get("message")
        or features.get("text")
        or ""
    )
    if len(accent_src.strip()) >= 40:
        out = merge_model_identity(out, {"accent": accent_features(accent_src)})
    harness = features.get("harness")
    if isinstance(harness, dict) and harness:
        out = merge_model_identity(out, {"harness": harness})
    if features.get("gate_miss"):
        out = merge_model_identity(out, {"gate_miss": True})
    out["rule_bank_version"] = RULE_BANK_VERSION
    return out


def fingerprint_hit_from_identity(identity: dict[str, Any] | None) -> dict[str, Any] | None:
    """Optional fingerprint hit for Sense / decide merge."""
    identity = identity or {}
    locked = identity.get("locked")
    if isinstance(locked, dict) and locked.get("normalized"):
        return {
            "id": f"model-claim-{locked['normalized'][:48]}",
            "family": "model_claim",
            "name": locked["normalized"],
            "priority": 88,
        }
    if identity.get("gate_miss"):
        return {
            "id": "model-gate-miss",
            "family": "model_claim",
            "name": "model_gate_miss",
            "priority": 60,
        }
    return None
