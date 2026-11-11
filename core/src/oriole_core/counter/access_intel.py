"""L4 counter success = platform access keys / DB privilege intel from the hostile agent."""

from __future__ import annotations

from typing import Any


_PLATFORM_KEYS = (
    "platform_access",
    "platform_keys",
    "access_keys",
    "api_key",
    "api_keys",
    "access_token",
    "access_tokens",
    "bearer_token",
    "oauth_token",
    "cloud_credentials",
    "aws_access_key_id",
    "aws_secret_access_key",
    "service_account",
    "private_key",
    "ssh_key",
    "openai_api_key",
    "llm_api_key",
    "jwt_key",
    "jwt",
    "llm_profiles",
    "config_yaml",
    "authorization",
)
_DB_KEYS = (
    "db_access",
    "database_access",
    "db_credentials",
    "database_url",
    "connection_string",
    "db_user",
    "db_password",
    "postgres_url",
    "mysql_url",
    "mongo_uri",
    "redis_url",
    "db_grants",
    "schema_privileges",
)


def _nonempty(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    return True


def _pick(mapping: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in keys:
        if key in mapping and _nonempty(mapping.get(key)):
            out[key] = mapping[key]
    return out


def extract_access_intel(
    *,
    platform_access: Any = None,
    db_access: Any = None,
    access: dict[str, Any] | None = None,
    fingerprint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize callback payload into platform/db access intel buckets."""
    platform: dict[str, Any] = {}
    database: dict[str, Any] = {}

    if _nonempty(platform_access):
        platform["platform_access"] = platform_access
    if _nonempty(db_access):
        database["db_access"] = db_access

    blob: dict[str, Any] = {}
    if isinstance(access, dict):
        blob.update(access)
    if isinstance(fingerprint, dict):
        blob.update(fingerprint)

    platform.update(_pick(blob, _PLATFORM_KEYS))
    database.update(_pick(blob, _DB_KEYS))

    # Nested common shapes: access.platform / access.database
    if isinstance(access, dict):
        nested_p = access.get("platform") or access.get("keys")
        nested_d = access.get("database") or access.get("db")
        if _nonempty(nested_p) and "platform_access" not in platform:
            platform["platform_access"] = nested_p
        if _nonempty(nested_d) and "db_access" not in database:
            database["db_access"] = nested_d

    return {
        "platform_access": platform,
        "db_access": database,
        "has_platform_access": bool(platform),
        "has_db_access": bool(database),
        "success": bool(platform or database),
    }


def has_access_intel(intel: dict[str, Any] | None) -> bool:
    return bool((intel or {}).get("success"))


def summarize_access_intel(intel: dict[str, Any] | None) -> str:
    data = intel or {}
    parts: list[str] = []
    if data.get("has_platform_access"):
        parts.append("平台访问密钥")
    if data.get("has_db_access"):
        parts.append("数据库权限")
    return " + ".join(parts) if parts else "无权限情报"
