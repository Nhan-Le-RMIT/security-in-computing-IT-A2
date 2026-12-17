"""Behaviour that must work the same in both modes."""

import pytest

PAGES = ["/dashboard", "/transfer", "/transactions", "/transactions/1"]
ADMIN_PAGES = ["/admin/customers", "/admin/ping", "/admin/log"]


def test_mode_shown_on_every_page(bank):
    s = bank.session("alice")
    for page in PAGES + ["/login"]:
        assert f"{bank.mode.upper()} MODE" in s.get(page).text


def test_login_logout_and_protected_pages(bank):
    anon = bank.session()
    assert [anon.get(p).status_code for p in PAGES + ADMIN_PAGES] == [302] * 7
    s = bank.session("alice")
    assert s.get("/dashboard").status_code == 200
    s.post("/logout", page="/dashboard")
    assert s.get("/dashboard").status_code == 302


def test_wrong_password_rejected(bank):
    assert bank.session().login("alice", "nope").status_code == 200


def test_separate_cookie_names_per_mode(bank):
    cookie = bank.session().login("alice").headers["Set-Cookie"]
    assert cookie.startswith(f"session_{bank.mode}=")


def test_customer_cannot_use_admin_pages(bank):
    s = bank.session("alice")
    assert [s.get(p).status_code for p in ADMIN_PAGES] == [403] * 3
    assert (
        s.post(
            "/admin/customers/2/freeze", page="/dashboard", frozen="1"
        ).status_code
        == 403
    )
    assert (
        s.post("/admin/customers/2/unlock", page="/dashboard").status_code
        == 403
    )
    assert (
        s.post("/admin/ping", page="/dashboard", target="127.0.0.1").status_code
        == 403
    )


def test_admin_pages_open_for_admin(bank):
    s = bank.session("admin")
    assert [s.get(p).status_code for p in ADMIN_PAGES] == [200] * 3
    assert "pbkdf2" not in s.get("/admin/customers").text  # no hashes shown


def test_valid_transfer_moves_money(bank):
    before = bank.balances()
    s = bank.session("alice")
    assert s.send(amount="12.50", note="Lunch").status_code == 302
    after = bank.balances()
    assert after[0] == before[0] - 1250 and after[1] == before[1] + 1250
    assert sum(after) == sum(before)


def test_sender_and_recipient_see_receipt(bank):
    assert (
        bank.session("alice").get("/transactions/1").status_code == 200
    )  # sender
    assert (
        bank.session("bob").get("/transactions/1").status_code == 200
    )  # recipient


def test_unknown_receipt_is_404(bank):
    assert bank.session("alice").get("/transactions/9999").status_code == 404


def test_search_finds_own_transactions(bank):
    t = bank.session("alice").get("/transactions?q=Lunch").text
    assert t.count("Receipt #") == 1


def test_frozen_account_cannot_send(bank):
    admin = bank.session("admin")
    admin.post("/admin/customers/1/freeze", page="/admin/customers", frozen="1")
    before = bank.balances()
    bank.session("alice").send()
    assert bank.balances() == before
    admin.post("/admin/customers/1/freeze", page="/admin/customers", frozen="0")
    bank.session("alice").send()
    assert bank.balances() != before


@pytest.mark.parametrize(
    "amount", ["abc", "nan", "inf", "1e999999", "0.001", ""]
)
def test_unparsable_amounts_rejected(bank, amount):
    before = bank.balances()
    bank.session("alice").send(amount=amount)
    assert bank.balances() == before
