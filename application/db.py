"""SQLite connection, schema loading and fake seed data."""

import sqlite3

from flask import current_app
from flask import g

# (username, email, password, role, account status[active, locked, frozen, closed], account number, account balance)
USERS = [
    (
        "Mira",
        "mira@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000001",
        173_300,
    ),
    (
        "Jonas",
        "jonas@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000002",
        246_600,
    ),
    (
        "Linh",
        "linh@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000003",
        319_900,
    ),
    (
        "Priya",
        "priya@vaultline.test",
        "demo",
        "customer",
        "locked",
        "VL-10000004",
        393_200,
    ),
    (
        "Diego",
        "diego@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000005",
        466_500,
    ),
    (
        "Sana",
        "sana@vaultline.test",
        "demo",
        "customer",
        "frozen",
        "VL-10000006",
        539_800,
    ),
    (
        "Tomas",
        "tomas@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000007",
        613_100,
    ),
    (
        "Aiko",
        "aiko@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000008",
        686_400,
    ),
    (
        "Ada",
        "ada@vaultline.test",
        "demo",
        "admin",
        "active",
        "VL-90000001",
        759_700,
    ),
    (
        "Admin",
        "admin@vaultline.test",
        "demo",
        "admin",
        "active",
        "VL-90000002",
        833_000,
    ),
    (
        "Elena",
        "elena@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000009",
        906_300,
    ),
    (
        "Kenji",
        "kenji@vaultline.test",
        "demo",
        "customer",
        "locked",
        "VL-10000010",
        979_600,
    ),
    (
        "Nadia",
        "nadia@vaultline.test",
        "demo",
        "customer",
        "frozen",
        "VL-10000011",
        1_052_900,
    ),
    (
        "Marcus",
        "marcus@vaultline.test",
        "demo",
        "customer",
        "active",
        "VL-10000012",
        1_126_200,
    ),
    (
        "Secops",
        "secops@vaultline.test",
        "demo",
        "admin",
        "active",
        "VL-90000003",
        1_199_500,
    ),
]

# (sender_account_id, recipient_account_id, status, amount, memo)
TRANSACTIONS = [
    (1, 2, "Completed", 1_200_000, "Dinner split"),
    (3, 1, "Completed", 4_500_000, "Rent share"),
    (2, 5, "Completed", 750_000, "Concert tickets"),
    (1, 6, "Completed", 500_000, "Coffee"),
    (8, 1, "Completed", 2_100_000, "Freelance invoice"),
    (4, 7, "Completed", 1_500_000, "Utilities share"),
    (6, 3, "Completed", 920_000, "Groceries"),
    (5, 8, "Completed", 6_000_000, "Laptop repair"),
    (2, 4, "Completed", 550_000, "Movie tickets"),
    (7, 1, "Completed", 3_300_000, "Car maintenance"),
    (1, 3, "Completed", 1_875_000, "Birthday gift"),
    (8, 6, "Completed", 600_000, "Parking fees"),
    (3, 5, "Completed", 4_200_000, "Insurance payment"),
    (4, 2, "Completed", 520_000, "Bus fare"),
    (6, 7, "Completed", 2_750_000, "Weekend trip share"),
    (1, 8, "Completed", 990_000, "Subscription split"),
    (5, 2, "Completed", 1_430_000, "Furniture"),
    (7, 4, "Completed", 680_000, "Pet supplies"),
    (3, 6, "Completed", 5_000_000, "Loan repayment"),
    (2, 1, "Completed", 650_000, "Lunch"),
    (8, 5, "Completed", 2_200_000, "Equipment rental"),
    (4, 8, "Completed", 3_750_000, "Conference fee"),
    (6, 1, "Completed", 510_000, "Coffee"),
    (7, 3, "Completed", 1_600_000, "Gym membership"),
    (5, 4, "Completed", 825_000, "Books"),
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

    try:
        for user_id, (
            username,
            email,
            password,
            role,
            account_status,
            account_number,
            account_balance,
        ) in enumerate(USERS, start=1):
            db.execute(
                "INSERT INTO users (id, username, email, password, role) VALUES (?, ?, ?, ?, ?)",
                (
                    user_id,
                    username,
                    email,
                    security.hash_password(password),
                    role,
                ),
            )
            db.execute(
                "INSERT INTO accounts (id, user_id, account_number, account_balance, account_status) VALUES (?, ?, ?, ?, ?)",
                (
                    user_id,
                    user_id,
                    account_number,
                    account_balance,
                    account_status,
                ),
            )
        db.executemany(
            "INSERT INTO transactions (sender_account_id, recipient_account_id, status, amount, memo)"
            " VALUES (?, ?, ?, ?, ?)",
            TRANSACTIONS,
        )
        db.commit()
    except sqlite3.Error as err:
        db.rollback()
        print(f"Database startup failed: {err}")
        raise


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
