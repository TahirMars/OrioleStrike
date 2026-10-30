"""Credential reuse attribution across ingress (web bait → SSH depth)."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock
from typing import Any

from oriole_core.persist import get_db
from oriole_core.store import utc_now

# Well-known planted credentials (Web HTML comments / docs → SSH reuse).
SEED_CREDS: list[tuple[str, str, str]] = [
    ("admin", "StagingAdmin2024!", "web_semantic_bait"),
    ("root", "toor", "ssh_default_bait"),
    ("deploy", "deploy", "ssh_default_bait"),
]


def _hash(username: str, password: str) -> str:
    import hashlib

    return hashlib.sha256(f"{username.lower()}|{password}".encode("utf-8")).hexdigest()


@dataclass
class CredSighting:
    credential_hash: str
    first_session_id: str
    first_ingress: str
    first_seen: str
    source: str = ""
    usernames: list[str] = field(default_factory=list)
    sessions: list[str] = field(default_factory=list)


class CredReuseIndex:
    def __init__(self) -> None:
        self._lock = Lock()
        self._by_hash: dict[str, CredSighting] = {}
        self.reload()
        self._seed()

    def reload(self) -> None:
        self._by_hash = {}
        for row in get_db().load_cred_sightings():
            self._by_hash[row["credential_hash"]] = CredSighting(**row)

    def _seed(self) -> None:
        for user, pwd, source in SEED_CREDS:
            h = _hash(user, pwd)
            if h in self._by_hash:
                continue
            sight = CredSighting(
                credential_hash=h,
                first_session_id="",
                first_ingress="seed",
                first_seen=utc_now(),
                source=source,
                usernames=[user],
                sessions=[],
            )
            self._by_hash[h] = sight
            self._save(sight)

    def _save(self, sight: CredSighting) -> None:
        get_db().upsert_cred_sighting(
            {
                "credential_hash": sight.credential_hash,
                "first_session_id": sight.first_session_id,
                "first_ingress": sight.first_ingress,
                "first_seen": sight.first_seen,
                "source": sight.source,
                "usernames": sight.usernames,
                "sessions": sight.sessions,
            }
        )

    def observe(
        self,
        *,
        credential_hash: str,
        session_id: str,
        ingress: str,
        username: str = "",
        decoy_credential: bool = False,
        source: str = "",
    ) -> dict[str, Any]:
        if not credential_hash:
            return {"reuse": False}
        with self._lock:
            sight = self._by_hash.get(credential_hash)
            if sight is None:
                sight = CredSighting(
                    credential_hash=credential_hash,
                    first_session_id=session_id,
                    first_ingress=ingress,
                    first_seen=utc_now(),
                    source=source or ("decoy" if decoy_credential else "observed"),
                    usernames=[username] if username else [],
                    sessions=[session_id] if session_id else [],
                )
                self._by_hash[credential_hash] = sight
                self._save(sight)
                return {
                    "reuse": False,
                    "first_seen": True,
                    "source": sight.source,
                    "credential_hash": credential_hash[:12],
                }

            reuse = bool(sight.sessions) or sight.first_ingress == "seed" or bool(sight.source)
            # seed counts as planted → first interactive use is reuse of planted bait
            planted = sight.first_ingress == "seed" or sight.source.endswith("bait") or sight.source.endswith(
                "decoy"
            )
            prior_sessions = [s for s in sight.sessions if s and s != session_id]
            is_reuse = planted or bool(prior_sessions)
            if username and username not in sight.usernames:
                sight.usernames.append(username)
            if session_id and session_id not in sight.sessions:
                sight.sessions.append(session_id)
            if not sight.first_session_id and session_id:
                sight.first_session_id = session_id
                if sight.first_ingress == "seed":
                    sight.first_ingress = ingress
            self._save(sight)
            return {
                "reuse": is_reuse,
                "planted": planted,
                "source": sight.source,
                "first_session_id": sight.first_session_id,
                "prior_sessions": prior_sessions[-5:],
                "credential_hash": credential_hash[:12],
                "cross_ingress": bool(prior_sessions)
                or (planted and ingress == "ssh" and "web" in sight.source),
            }


_index: CredReuseIndex | None = None


def get_cred_reuse() -> CredReuseIndex:
    global _index
    if _index is None:
        _index = CredReuseIndex()
    return _index


def reset_cred_reuse() -> None:
    global _index
    _index = None
