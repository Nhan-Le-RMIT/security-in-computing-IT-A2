"""CLI conventions shared by every attack script.

Every script is run the same way:

    python attack_xxx.py --target vulnerable     # port 5000, the attack should WORK
    python attack_xxx.py --target secure         # port 5001, the attack should be BLOCKED

There is deliberately no --host, --port, --user or --password option.

Exit codes:
    0  outcome matched the lesson (exploited on vulnerable, blocked on secure)
    1  outcome did NOT match (the demo is broken, or a defense failed)
    2  refused by the scope guardrails, or bad arguments
    3  target not reachable, or not running in the expected mode
"""

import argparse
from dataclasses import dataclass
from dataclasses import field
from html import unescape
import re
import sys

import requests

from scope import MODE_BANNER
from scope import TARGETS
from scope import ScopedSession
from scope import ScopeError
from scope import base_url
from scope import demo_password

EXIT_MATCHED, EXIT_MISMATCH, EXIT_REFUSED, EXIT_UNREACHABLE = 0, 1, 2, 3

EXPLOITED, BLOCKED = "EXPLOITED", "BLOCKED"  # plain text labels, no icons


class TargetError(Exception):
    """The app is not reachable or is running in the wrong mode."""


@dataclass
class Result:
    """What one attack found. Attack modules return this from run(target)."""

    attack: str
    target: str  # "vulnerable" or "secure"
    exploited: bool
    evidence: list = field(default_factory=list)  # short plain-text facts
    defense: str = ""  # when blocked: which mechanism stopped it

    @property
    def label(self):
        return EXPLOITED if self.exploited else BLOCKED

    @property
    def matches_lesson(self):
        return self.exploited == (self.target == "vulnerable")


def build_parser(prog, description):
    parser = argparse.ArgumentParser(prog=prog, description=description)
    parser.add_argument(
        "--target",
        required=True,
        choices=sorted(TARGETS),
        help="vulnerable = port 5000, secure = port 5001",
    )
    return parser


def preflight(session, target):
    """Confirm the right app answers on the port, so results are not misread."""
    url = base_url(target, session.allow_attacker_page) + "/login"
    try:
        page = session.get(url)
    except requests.RequestException as error:
        raise TargetError(
            f"cannot reach {url}. Is `docker compose up` running? ({error})"
        ) from error
    match = MODE_BANNER.search(page.text)
    if page.status_code != 200 or not match:
        raise TargetError(
            f"{url} does not look like the demo bank (status {page.status_code})"
        )
    if match.group(1).lower() != target:
        raise TargetError(
            f"port for '{target}' is running in {match.group(1).lower()} mode"
        )


def csrf_token(html):
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return match.group(1) if match else None


def form_post(session, mode, path, page=None, **data):
    """POST a form like the browser would, adding the CSRF token when the page has one.

    This is the app's own form, fetched legitimately. It is NOT used by the CSRF
    attack, which must forge a request without ever seeing a token.
    """
    base = base_url(mode, session.allow_attacker_page)
    token = csrf_token(session.get(base + (page or path)).text)
    if token:
        data["csrf_token"] = token
    return session.post(base + path, data=data, allow_redirects=False)


def demo_login(session, mode, username):
    """Log in as one of the hardcoded demo users. Returns True on success."""
    reply = form_post(
        session,
        mode,
        "/login",
        username=username,
        password=demo_password(username),
    )
    return reply.status_code == 302


def pre_text(html):
    """Text inside the first <pre> block (where the ping tool prints its output)."""
    match = re.search(r"<pre[^>]*>(.*?)</pre>", html, re.S)
    return unescape(match.group(1)) if match else ""


def print_result(result):
    print(f"\nEVIDENCE ({result.attack}, {result.target}):")
    for line in result.evidence:
        print(f"  - {line}")
    print(f"RESULT: {result.label}")
    if not result.exploited and result.defense:
        print(f"DEFENSE: {result.defense}")


def run_cli(prog, description, run):
    """Standard main() for an attack script. `run(target)` must return a Result."""
    args = build_parser(prog, description).parse_args()
    print(
        f"{prog}: scope is 127.0.0.1 only, demo ports 5000 and 5001 (plus 5002 for the CSRF page)"
    )
    try:
        result = run(args.target)
    except ScopeError as error:
        print(f"REFUSED by scope guardrails: {error}")
        return EXIT_REFUSED
    except TargetError as error:
        print(f"TARGET PROBLEM: {error}")
        return EXIT_UNREACHABLE
    print_result(result)
    expected = EXPLOITED if args.target == "vulnerable" else BLOCKED
    print(
        f"EXPECTED on {args.target}: {expected} -> {'as expected' if result.matches_lesson else 'UNEXPECTED'}"
    )
    return EXIT_MATCHED if result.matches_lesson else EXIT_MISMATCH


def main_guard(prog, description, run):
    """Call from `if __name__ == "__main__":` in each script."""
    sys.exit(run_cli(prog, description, run))
