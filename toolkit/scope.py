"""Scope guardrails for the attack toolkit. Enforced in code, with no override.

Every script talks to the demo apps only through ScopedSession (HTTP) or a browser
context wrapped by guard_browser_context(). Both refuse anything that is not:
  - the host 127.0.0.1 (or localhost, which is rewritten to 127.0.0.1), and
  - port 5000 (vulnerable) or 5001 (secure), plus 5002 (attacker page) only when
    the caller opts in, which only attack_csrf.py does.

There is no flag, environment variable or argument that widens this list.
"""

import re
from types import MappingProxyType
from urllib.parse import urlsplit

import requests

HOST = "127.0.0.1"
_HOST_NAMES = {"127.0.0.1", "localhost"}

# The allow-list is a fixed constant, NOT derived from TARGETS, so changing a mapping
# at runtime can never widen the scope. TARGETS itself is read-only.
_DEMO_PORTS = frozenset({5000, 5001})
TARGETS = MappingProxyType(
    {"vulnerable": 5000, "secure": 5001}
)  # the only two apps
ATTACKER_PAGE_PORT = 5002  # CSRF demo page, opt-in only

# Fictional demo accounts of the fictional app. Nothing else can be used to log in.
DEMO_USERS = {
    "alice": "alice123",
    "bob": "bob123",
    "charlie": "charlie123",
    "admin": "admin123",
}

REQUEST_TIMEOUT = 10  # seconds


class ScopeError(Exception):
    """Raised when something tries to leave the allowed scope."""


def allowed_ports(allow_attacker_page=False):
    ports = set(_DEMO_PORTS)
    if allow_attacker_page:
        ports.add(ATTACKER_PAGE_PORT)
    return ports


def check_url(url, allow_attacker_page=False):
    """Return the URL with the host normalised to 127.0.0.1, or raise ScopeError."""
    try:
        parts = urlsplit(url)
        host, port = (
            parts.hostname,
            parts.port,
        )  # .port raises ValueError if malformed
    except ValueError as error:
        raise ScopeError(f"unparseable URL refused: {url!r}") from error
    if parts.scheme != "http":
        raise ScopeError(f"only plain http is allowed, refused: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ScopeError(f"credentials inside a URL are refused: {url!r}")
    if host not in _HOST_NAMES:
        raise ScopeError(
            f"host {host!r} is outside the allowed scope (127.0.0.1 only)"
        )
    if port not in allowed_ports(allow_attacker_page):
        raise ScopeError(f"port {port!r} is not an allowed demo port")
    netloc = f"{HOST}:{port}"
    return parts._replace(netloc=netloc).geturl()


def base_url(target, allow_attacker_page=False):
    """Base URL of a demo app, e.g. 'vulnerable' -> http://127.0.0.1:5000."""
    if target not in TARGETS:
        raise ScopeError(
            f"unknown target {target!r}; expected one of {sorted(TARGETS)}"
        )
    return check_url(f"http://{HOST}:{TARGETS[target]}", allow_attacker_page)


def demo_password(username):
    """Password of a hardcoded demo user. Arbitrary credentials are refused."""
    if username not in DEMO_USERS:
        raise ScopeError(
            f"{username!r} is not one of the demo users {sorted(DEMO_USERS)}"
        )
    return DEMO_USERS[username]


class ScopedSession(requests.Session):
    """requests.Session that checks EVERY request, including each redirect hop."""

    def __init__(self, allow_attacker_page=False):
        super().__init__()
        self.allow_attacker_page = allow_attacker_page
        self.trust_env = False  # ignore HTTP_PROXY and similar: no detours for 127.0.0.1 traffic
        self.proxies = {}

    def send(self, request, **kwargs):
        request.url = check_url(
            request.url, self.allow_attacker_page
        )  # before any network I/O
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = REQUEST_TIMEOUT
        return super().send(request, **kwargs)


_SAFE_NON_NETWORK = ("about:", "data:", "blob:")


def guard_browser_context(context, extra_ports=(), allow_attacker_page=False):
    """Make a Playwright browser context abort every request outside the scope.

    extra_ports lets XSS demo's 127.0.0.1-only listener receive the stolen cookie.
    The listener is the only extra destination, and only on 127.0.0.1.
    """
    extra = {int(p) for p in extra_ports}

    def handler(route):
        url = route.request.url
        if url.startswith(_SAFE_NON_NETWORK):
            return route.continue_()
        try:
            parts = urlsplit(url)
            if (
                parts.hostname in _HOST_NAMES
                and parts.port in extra
                and parts.scheme == "http"
            ):
                return route.continue_()
            check_url(url, allow_attacker_page)
        except ScopeError:
            return route.abort()
        return route.continue_()

    context.route("**/*", handler)


def bind_loopback_only(host):
    """Listeners (the XSS cookie catcher) may bind to 127.0.0.1 only, never 0.0.0.0."""
    if host != HOST:
        raise ScopeError(
            f"listeners may only bind to {HOST}, refused: {host!r}"
        )
    return host


MODE_BANNER = re.compile(r"\b(VULNERABLE|SECURE) MODE\b")
