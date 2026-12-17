"""Settings that depend on the MODE environment variable."""

from datetime import timedelta
import os
import secrets

MODES = ("vulnerable", "secure")


def load_config(mode=None):
    mode = mode or os.environ.get("MODE", "secure")
    if mode not in MODES:
        # Fail loudly: a typo must never silently pick a mode
        raise ValueError(f"MODE must be one of {MODES}, got {mode!r}")

    secure = mode == "secure"
    return {
        "MODE": mode,
        "SECRET_KEY": secrets.token_hex(32),  # new on each start
        "DATABASE": os.path.join(
            os.environ.get("DATA_DIR", "/data"), f"bank_{mode}.db"
        ),
        # Different names: browsers share cookies between ports on one host
        "PERMANENT_SESSION_LIFETIME": timedelta(
            minutes=15
        ),  # idle timeout, secure mode only
        "SESSION_COOKIE_NAME": f"session_{mode}",
        # VULNERABLE: in vulnerable mode JavaScript can read the session cookie
        "SESSION_COOKIE_HTTPONLY": secure,
        # VULNERABLE: in vulnerable mode no SameSite attribute is sent
        "SESSION_COOKIE_SAMESITE": "Lax" if secure else None,
    }
