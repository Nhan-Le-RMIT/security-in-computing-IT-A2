"""SQLite connection, schema loading and fake seed data."""

import sqlite3

from flask import current_app
from flask import g

# (username, password, role, account number, balance in cents). All fake.
USERS = [
    ("alice", "alice123", "customer", "BW-1001", 250_000),
    ("bob", "bob123", "customer", "BW-1002", 180_000),
    ("charlie", "charlie123", "customer", "BW-1003", 320_000),
    ("admin", "admin123", "admin", "BW-9000", 500_000),
]

# (sender account, recipient account, cents, note). Accounts: 1 alice, 2 bob,
# 3 charlie, 4 admin. Several rows do not involve alice (used in the IDOR demo).
TRANSACTIONS = [
    (1, 2, 4_500, "Lunch"),
    (2, 3, 12_000, "Private: surprise party fund for Alice"),
    (3, 1, 8_000, "Concert tickets"),
    (3, 2, 95_000, "Private: rent share"),
    (2, 1, 2_500, "Coffee"),
    (4, 3, 15_000, "Refund of bank fee"),
]


def get_db():
    """One connection per request."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")  # off by default in SQLite
    return g.db


def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    """Rebuild the database so every demo starts from the same state."""
    db = get_db()
    scripts = ["schema.sql"]
    if current_app.config["MODE"] == "secure":
        scripts.append("schema_secure.sql")
    for name in scripts:
        with current_app.open_resource(name, mode="r") as f:
            db.executescript(f.read())

    security = current_app.extensions["security"]
    for user_id, (username, password, role, number, balance) in enumerate(
        USERS, start=1
    ):
        db.execute(
            "INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
            (user_id, username, security.hash_password(password), role),
        )
        db.execute(
            "INSERT INTO accounts (id, user_id, account_number, balance_cents) VALUES (?, ?, ?, ?)",
            (user_id, user_id, number, balance),
        )
    db.executemany(
        "INSERT INTO transactions (sender_account_id, recipient_account_id, amount_cents, note)"
        " VALUES (?, ?, ?, ?)",
        TRANSACTIONS,
    )
    db.commit()


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
