"""Every attack from test_vulnerable.py must fail here, and the extra layers must hold."""

import datetime
import hashlib
import logging
import os
import shutil
import threading
import time

import pytest

linux_shell = pytest.mark.skipif(
    os.name == "nt" or shutil.which("ping") is None,
    reason="needs ping: run `docker compose run --rm tests`",
)

UNION = (
    "x' UNION SELECT id, '-', username, role, 0, password_hash FROM users-- "
)


# ---- The five attacks ------------------------------------------------------


def test_sql_injection_login_rejected(secure):
    s = secure.session()
    assert s.login("admin' --", "x").status_code == 200
    assert s.login("'", "x").status_code == 200


def test_sql_injection_search_returns_no_hashes(secure):
    r = secure.session("alice").get("/transactions", query_string={"q": UNION})
    body = r.text.split("<tbody>")[-1]
    assert r.status_code == 200 and "admin" not in body and "scrypt" not in body


def test_search_wildcards_are_literal(secure):
    assert (
        "Receipt #"
        not in secure.session("alice").get("/transactions?q=%25%25xx").text
    )


@linux_shell
@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1; echo INJECTED",
        "127.0.0.1 && id",
        "$(id)",
        "-h",
        "localhost",
        "::1",
        "127.0.0.1\nid",
    ],
)
def test_shell_injection_rejected(secure, target):
    out = (
        secure.session("admin")
        .post("/admin/ping", target=target)
        .text.split("<pre")[-1]
    )
    assert "Rejected" in out and "INJECTED" not in out


def test_valid_ip_is_accepted(secure):
    out = (
        secure.session("admin")
        .post("/admin/ping", target="127.0.0.1")
        .text.split("<pre")[-1]
    )
    assert (
        "Rejected" not in out
    )  # the ping itself may fail in a sandbox, but it ran


def test_stored_xss_is_escaped(secure):
    payload = "<img src=x onerror=alert(1)>"
    secure.session("bob").send(to="BW-1001", amount="1", note=payload)
    page = secure.session("alice").get("/transactions").text
    assert payload not in page and "&lt;img" in page


def test_csp_blocks_inline_script_and_has_no_inline_code(secure):
    s = secure.session("alice")
    csp = s.get("/dashboard").headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp
    for page in ("/dashboard", "/transfer", "/transactions"):
        assert (
            "<script" not in s.get(page).text
            and "style=" not in s.get(page).text
        )


def test_csrf_missing_or_bad_token_blocked(secure):
    s = secure.session("alice")
    before = secure.balances()
    forged = {"recipient": "BW-1003", "amount": "100", "note": "forged"}
    assert s.client.post("/transfer", data=forged).status_code == 400
    assert (
        s.client.post(
            "/transfer", data={**forged, "csrf_token": "wrong"}
        ).status_code
        == 400
    )
    assert secure.balances() == before


def test_csrf_blocks_other_state_changing_posts(secure):
    s = secure.session("alice")
    assert s.client.post("/logout").status_code == 400
    admin = secure.session("admin")
    assert (
        admin.client.post(
            "/admin/customers/2/freeze", data={"frozen": "1"}
        ).status_code
        == 400
    )
    assert (
        secure.query("SELECT is_frozen FROM accounts WHERE id = 2")[0][0] == 0
    )


def test_csrf_block_is_logged_under_victim_so_cookie_was_sent(secure):
    """Same-site request: the cookie arrives, so only the token stopped it (not SameSite)."""
    secure.session("alice").client.post(
        "/transfer", data={"recipient": "BW-1003", "amount": "1"}
    )
    assert ("csrf_blocked", "alice") in secure.query(
        "SELECT event, username FROM security_events"
    )


def test_idor_blocked(secure):
    r = secure.session("alice").get("/transactions/4")
    assert r.status_code == 404 and "rent share" not in r.text
    assert secure.session("admin").get("/transactions/1").status_code == 404
    assert ("receipt_denied", "alice") in secure.query(
        "SELECT event, username FROM security_events"
    )


# ---- Defense in depth ------------------------------------------------------


@pytest.mark.parametrize(
    "fields",
    [
        {"amount": "-50"},
        {"amount": "0"},
        {"amount": "999999"},
        {"amount": "100000.01"},
        {"amount": "1", "to": "BW-1001"},
        {"amount": "1", "note": "x" * 201},
        {"amount": "1", "note": "a\nb"},
        {"amount": "nan"},
        {"amount": "1", "to": "NOPE"},
    ],
)
def test_invalid_transfers_change_nothing(secure, fields):
    before = secure.balances()
    secure.session("alice").send(**fields)
    assert secure.balances() == before


def test_database_triggers_are_a_second_safety_net(secure):
    import sqlite3

    with pytest.raises(sqlite3.Error):
        secure.run("UPDATE accounts SET balance_cents = -1 WHERE id = 1")
    with pytest.raises(sqlite3.Error):
        secure.run(
            "INSERT INTO transactions (sender_account_id, recipient_account_id, amount_cents)"
            " VALUES (1, 2, -5)"
        )


def test_transfer_is_atomic(secure):
    secure.run(
        "CREATE TRIGGER boom BEFORE INSERT ON transactions "
        "BEGIN SELECT RAISE(ABORT, 'boom'); END"
    )
    before = secure.balances()
    r = secure.session("alice").send(amount="10")
    assert (
        r.status_code == 200 and secure.balances() == before
    )  # rolled back completely


def test_simultaneous_transfers_cannot_overdraw(secure):
    sessions = [secure.session("alice") for _ in range(6)]
    tokens = [s.token("/transfer") for s in sessions]

    def go(s, t):
        s.client.post(
            "/transfer",
            data={"recipient": "BW-1002", "amount": "1000", "csrf_token": t},
        )

    threads = [
        threading.Thread(target=go, args=(s, t))
        for s, t in zip(sessions, tokens)
    ]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert (
        secure.balances()[0] == 50_000
    )  # $2,500 allows exactly two $1,000 transfers: $500 left


def test_cookie_is_httponly_samesite_and_expires(secure):
    cookie = secure.session().login("alice").headers["Set-Cookie"]
    assert (
        "HttpOnly" in cookie
        and "SameSite=Lax" in cookie
        and "Expires=" in cookie
    )


def test_session_expires_when_idle(secure):
    secure.app.config["PERMANENT_SESSION_LIFETIME"] = datetime.timedelta(
        seconds=1
    )
    s = secure.session("bob")
    time.sleep(2.2)
    assert s.get("/dashboard").status_code == 302


def test_login_is_renewed_on_login(secure):
    s = secure.session()
    s.client.get("/login")
    old = s.client.get_cookie("session_secure")
    s.login("alice")
    assert s.client.get_cookie("session_secure").value != old.value


def test_login_attempt_limit_and_admin_unlock(secure):
    s = secure.session()
    for _ in range(5):
        s.login("charlie", "bad")
    assert (
        s.login("charlie").status_code == 429
    )  # locked even with the right password
    secure.session("admin").post(
        "/admin/customers/3/unlock", page="/admin/customers"
    )
    assert s.login("charlie").status_code == 302


def test_passwords_are_salted_hashes(secure):
    stored = dict(secure.query("SELECT username, password_hash FROM users"))
    assert stored["alice"] != hashlib.sha256(b"alice123").hexdigest()
    assert stored["alice"].startswith(("scrypt:", "pbkdf2:"))
    from werkzeug.security import generate_password_hash

    assert generate_password_hash("same") != generate_password_hash(
        "same"
    )  # random salt


def test_security_events_logged_without_passwords(secure, caplog):
    caplog.set_level(logging.INFO)
    secure.session().login("alice", "Sup3rSecret!")
    secure.session("alice").send(amount="-1")
    events = {e for (e,) in secure.query("SELECT event FROM security_events")}
    assert {"login_failed", "login_ok", "transfer_rejected"} <= events
    everything = (
        str(secure.query("SELECT * FROM security_events")) + caplog.text
    )
    assert "Sup3rSecret!" not in everything
    assert "login_failed" in secure.session("admin").get("/admin/log").text


def test_log_forging_is_neutralised(secure):
    secure.session().login("al\nSECURITY event=fake", "x")
    assert all(
        "\n" not in n
        for (n,) in secure.query("SELECT username FROM security_events")
    )


def test_security_headers_present(secure):
    h = secure.session("alice").get("/dashboard").headers
    assert (
        h["X-Content-Type-Options"] == "nosniff"
        and h["X-Frame-Options"] == "DENY"
    )
    assert (
        h["Referrer-Policy"] == "no-referrer"
        and h["Cache-Control"] == "no-store"
    )


def test_errors_hide_technical_details(secure):
    r = secure.session("alice").get("/nope")
    assert r.status_code == 404 and "Traceback" not in r.text
