"""Test defaults: isolated SQLite + auth off for API tests.

Dedicated auth coverage lives in test_auth.py (enables ORIOLE_AUTH).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Must run before settings/app import in collected tests.
_tmp = Path(tempfile.mkdtemp(prefix="oriole-test-"))
os.environ["CORE_DB_PATH"] = str(_tmp / "oriole-test.db")
os.environ["DATABASE_URL"] = ""
os.environ["CORE_OBJECT_STORE"] = str(_tmp / "objects")
os.environ.setdefault("ORIOLE_AUTH", "off")
os.environ.setdefault("ORIOLE_ADMIN_USER", "admin")
os.environ.setdefault("ORIOLE_ADMIN_PASSWORD", "test-admin-pass")
os.environ.setdefault("ORIOLE_SERVICE_TOKEN", "test-service-token")
