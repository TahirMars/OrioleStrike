from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    oriole_env: str = "dev"
    oriole_canary_secret: str = "change-me"
    oriole_l3: str = "off"
    oriole_l4: str = "off"
    oriole_deception: str = "on"
    oriole_persona: str = "on"
    # Management auth (Console + Admin API). Edge uses service token.
    oriole_auth: str = "on"
    oriole_admin_user: str = "admin"
    oriole_admin_password: str = "change-me"
    oriole_service_token: str = "change-me-service"
    oriole_admin_token_ttl_seconds: int = 43200
    oriole_evidence_signing_key: str = ""  # empty → fall back to canary secret
    oriole_plugin_signing_key: str = ""  # empty → evidence key → canary secret
    oriole_plugin_enforce: str = "on"  # on → L4 distribution checks signed catalog
    core_host: str = "0.0.0.0"
    core_port: int = 8080
    core_db_path: str = "./data/oriole.db"
    core_object_store: str = "./data/objects"

    # Defender-side LLM for Persona (optional; stub used when unset)
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    ollama_base_url: str = ""
    persona_model: str = "llama3.2"
    persona_daily_token_budget: int = 50000
    persona_cache_ttl_seconds: int = 600

    # P2: persistence + SIEM + hot rules
    database_url: str = ""  # e.g. postgresql://oriole:oriole@127.0.0.1:5432/oriole
    siem_webhook_url: str = ""
    siem_event_types: str = ""  # empty → defaults in siem.py
    siem_sync: bool = False
    rules_pack_path: str = "./data/rules_pack.json"

    # P2 discovery + bus
    redis_url: str = ""  # e.g. redis://127.0.0.1:6379/0
    redis_stream: str = "oriole.events"
    discovery_daily_quota: int = 100
    netlas_api_key: str = ""
    leakix_api_key: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    urlscan_api_key: str = ""

    def feature_on(self, name: str) -> bool:
        value = getattr(self, name).lower()
        return value in {"on", "true", "1"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
