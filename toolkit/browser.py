"""Playwright helpers shared by attack_xss.py and attack_csrf.py.

Every browser context is wrapped in scope.guard_browser_context(), so the browser itself
cannot reach anything except the demo ports (and, for the XSS demo, the one listener
port on 127.0.0.1). Proxies are switched off so loopback traffic never takes a detour.
"""

from contextlib import contextmanager

from cli import TargetError
from scope import base_url
from scope import demo_password
from scope import guard_browser_context

PAGE_TIMEOUT_MS = 8000


@contextmanager
def guarded_browser(extra_ports=(), allow_attacker_page=False):
    """Yield a headless Chromium context that aborts every out-of-scope request."""
    try:
        from playwright.sync_api import Error
        from playwright.sync_api import sync_playwright
    except ImportError as error:
        raise TargetError(
            "Playwright is not installed: run `pip install -r requirements.txt`"
        ) from error
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(args=["--no-proxy-server"])
        except Error as error:
            raise TargetError(
                "Chromium is not installed: run `playwright install chromium`"
            ) from error
        try:
            context = browser.new_context(
                viewport={"width": 1100, "height": 800}
            )
            context.set_default_timeout(PAGE_TIMEOUT_MS)
            guard_browser_context(context, extra_ports, allow_attacker_page)
            yield context
        finally:
            browser.close()


def browser_login(page, target, username):
    """Log in through the real login form as a hardcoded demo user. Returns True on success."""
    from playwright.sync_api import TimeoutError as PlaywrightTimeout

    base = base_url(target)
    page.goto(base + "/login")
    page.fill("[name=username]", username)
    page.fill("[name=password]", demo_password(username))
    page.click("main button[type=submit]")
    try:
        page.wait_for_url(base + "/dashboard")
    except PlaywrightTimeout:
        return False
    return True
