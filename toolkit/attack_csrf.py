import re

from browser import browser_login
from browser import guarded_browser
from cli import Result
from cli import TargetError
from cli import demo_login
from cli import main_guard
from cli import preflight
import requests
from scope import ATTACKER_PAGE_PORT
from scope import HOST
from scope import ScopedSession
from scope import base_url
from scope import check_url

NAME = "CSRF"
ATTACKER_URL = check_url(
    f"http://{HOST}:{ATTACKER_PAGE_PORT}/", allow_attacker_page=True
)
FORGED_CENTS = 10_000  # the attacker page asks for $100.00
FORGED_NOTE = "Prize processing fee"
MONEY = re.compile(r"\$([\d,]+)\.(\d\d)")


def to_cents(text):
    match = MONEY.search(text)
    if not match:
        raise TargetError(f"could not read a balance from {text!r}")
    return int(match.group(1).replace(",", "")) * 100 + int(match.group(2))


def dollars(cents):
    return f"${cents // 100:,}.{cents % 100:02d}"


def check_attacker_page():
    """The attacker page must be up and must set no cookies."""
    try:
        reply = ScopedSession(allow_attacker_page=True).get(ATTACKER_URL)
    except requests.RequestException as error:
        raise TargetError(
            "the attacker page on :5002 is not reachable. Is the `attacker` service "
            f"from docker compose running? ({error})"
        ) from error
    if reply.status_code != 200:
        raise TargetError(f"attacker page answered HTTP {reply.status_code}")
    if reply.headers.get("Set-Cookie"):
        raise TargetError(
            "the attacker page sets a cookie, which it must never do"
        )


def count_blocked_logins_of_alice(mode):
    """Rows in the admin security log with csrf_blocked and alice (secure mode only)."""
    admin = ScopedSession()
    if not demo_login(admin, mode, "admin"):
        raise TargetError(
            "cannot log in as demo user admin; restart the containers to reset the data"
        )
    page = admin.get(base_url(mode) + "/admin/log").text
    rows = re.findall(r"<tr>(.*?)</tr>", page, re.S)
    return sum(1 for row in rows if "csrf_blocked" in row and "alice" in row)


def run(mode):
    preflight(ScopedSession(), mode)
    check_attacker_page()
    evidence = ["attacker page on :5002 is up and sets no cookies"]
    logged_before = (
        count_blocked_logins_of_alice(mode) if mode == "secure" else 0
    )

    with guarded_browser(allow_attacker_page=True) as context:
        page = context.new_page()  # one browser profile: alice's bank cookie and the attacker page share it
        if not browser_login(page, mode, "alice"):
            raise TargetError("the browser could not log in as demo user alice")
        base = base_url(mode)

        def balance():
            page.goto(base + "/dashboard")
            return to_cents(page.inner_text(".balance"))

        before = balance()
        page.goto(ATTACKER_URL)
        # The button opens the bank's answer in a new tab (the form has target="_blank")
        with context.expect_page() as popup:
            page.get_by_role(
                "button", name=f"Claim prize ({mode} bank)"
            ).click()
        bank_answer = popup.value
        bank_answer.wait_for_load_state()
        answer = " ".join(bank_answer.inner_text("main").split())[:70]
        after = balance()
        page.goto(base + "/transactions")
        in_history = FORGED_NOTE in page.content()

    evidence += [
        f"alice logged in to the {mode} bank; balance before: {dollars(before)}",
        f"alice's balance after the attacker page was used: {dollars(after)}",
        f"the bank's answer in the new tab: {answer!r}",
    ]

    if before - after == FORGED_CENTS and in_history:
        evidence.append(
            f"alice's history now lists a forged transfer with the note {FORGED_NOTE!r}"
        )
        return Result(NAME, mode, True, evidence)

    evidence.append(
        "no money moved and no forged transfer appears in alice's history"
    )
    if "CSRF" in answer:
        defense = "blocked by the CSRF token check (HTTP 400, missing or invalid CSRF token)"
        if (
            mode == "secure"
            and count_blocked_logins_of_alice(mode) > logged_before
        ):
            evidence.append(
                "admin security log: csrf_blocked recorded under alice, so her cookie DID reach "
                "the bank; same site, so SameSite did not stop it, only the token did"
            )
            defense += "; SameSite alone would not have helped (same site)"
        return Result(NAME, mode, False, evidence, defense)
    return Result(
        NAME, mode, False, evidence, "blocked, but the reason is not recognised"
    )


if __name__ == "__main__":
    main_guard(
        "attack_csrf.py",
        "CSRF demo (forged transfer from the attacker page)",
        run,
    )
