"""The CSRF attacker page must stay harmless: no cookies, no login, only a form."""

from attacker.app import PAYLOAD
from attacker.app import app


def test_attacker_page_sets_no_cookies_and_targets_both_banks():
    r = app.test_client().get("/")
    assert r.status_code == 200 and "Set-Cookie" not in r.headers
    page = r.text
    assert (
        "http://127.0.0.1:5000/transfer" in page
        and "http://127.0.0.1:5001/transfer" in page
    )
    assert "csrf_token" not in page.replace("No csrf_token field", "")
    for name, value in PAYLOAD.items():
        assert f'name="{name}" value="{value}"' in page


def test_attacker_page_explains_samesite():
    assert "port is ignored" in app.test_client().get("/").text
