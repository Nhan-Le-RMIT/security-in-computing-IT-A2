"""Shared helpers. Every test gets a fresh app and a fresh database."""

import re
import sqlite3

import pytest

from app import create_app


class Session:
    """A browser-like client. In secure mode it fetches CSRF tokens like a real page would."""

    def __init__(self, app):
        self.client = app.test_client()
        self.uses_csrf = app.config["MODE"] == "secure"

    def get(self, url, **kw):
        return self.client.get(url, **kw)

    def token(self, page):
        match = re.search(
            r'name="csrf_token" value="([^"]+)"', self.client.get(page).text
        )
        return match.group(1) if match else None

    def post(self, url, page=None, **data):
        """POST a form. `page` is the page whose form holds the token (default: same URL)."""
        if self.uses_csrf and "csrf_token" not in data:
            data["csrf_token"] = self.token(page or url)
        return self.client.post(url, data=data)

    def login(self, username, password=None):
        return self.post(
            "/login", username=username, password=password or username + "123"
        )

    def send(self, to="BW-1002", amount="10", note="", **extra):
        return self.post(
            "/transfer", recipient=to, amount=amount, note=note, **extra
        )


class Bank:
    """One running app plus direct database access for checking the real state."""

    def __init__(self, mode, path):
        self.mode, self.path = mode, str(path)
        self.app = create_app(mode, self.path)

    def session(self, username=None):
        s = Session(self.app)
        if username:
            assert s.login(username).status_code == 302
        return s

    def query(self, sql, params=()):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            return db.execute(sql, params).fetchall()
        finally:
            db.close()

    def run(self, sql):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute(sql)
            db.commit()
        finally:
            db.close()

    def balances(self):
        return [
            r[0]
            for r in self.query(
                "SELECT balance_cents FROM accounts ORDER BY id"
            )
        ]


@pytest.fixture
def vuln(tmp_path):
    return Bank("vulnerable", tmp_path / "v.db")


@pytest.fixture
def secure(tmp_path):
    return Bank("secure", tmp_path / "s.db")


@pytest.fixture(params=["vulnerable", "secure"])
def bank(request, tmp_path):
    """Runs a test once per mode, for behaviour both modes must share."""
    return Bank(request.param, tmp_path / f"{request.param}.db")
