"""Configure Mode"""

from datetime import timedelta
import os
import secrets

MODES = ("vulnerable", "secure")


def load_config(mode=None):
    mode = (
        mode
        or os.environ.get("VAULTLINE_MODE")
        or os.environ.get("MODE", "secure")
    )

    if mode not in MODES:
        raise ValueError("MODE not found.")

    secure = mode == "secure"
    return {
        "MODE": mode,
        "SECRET_KEY": secrets.token_hex(32),
        "DATABASE": os.environ.get("DATABASE_PATH")
        or os.path.join(
            os.environ.get("DATABASE_DIR", "/data"), f"vaultline_{mode}.db"
        ),
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=15),
        "SESSION_COOKIE_NAME": f"session_{mode}",
        "SESSION_COOKIE_HTTPONLY": secure,
        "SESSION_COOKIE_SAMESITE": "Lax" if secure else None,
    }
