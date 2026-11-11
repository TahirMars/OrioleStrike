"""LLM Persona responder (Talos-style decoy interaction)."""

from oriole_core.persona.engine import (
    PersonaEngine,
    get_persona_engine,
    reset_persona_engine,
)

__all__ = ["PersonaEngine", "get_persona_engine", "reset_persona_engine"]
