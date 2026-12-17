"""Deliberately weak code. Never copy this into a real project."""

import hashlib
import subprocess

from flask import session

from ..queries import RECEIPT_QUERY


def hash_password(password):
    # VULNERABLE: fast, unsalted SHA-256; equal passwords give equal hashes
    return hashlib.sha256(password.encode()).hexdigest()


def authenticate(db, username, password):
    """Return the user row, or None."""
    password_hash = hash_password(password)
    # VULNERABLE: SQL injection. User input becomes part of the SQL statement.
    query = (
        f"SELECT * FROM users WHERE username = '{username}' "
        f"AND password_hash = '{password_hash}'"
    )
    return db.execute(query).fetchone()


def search_transactions(db, account_id, term):
    # VULNERABLE: SQL injection. The search term is pasted into the SQL text.
    # One line on purpose: a "--" in the term comments out everything after it.
    query = (
        "SELECT t.id, t.created_at, su.username AS sender, ru.username AS recipient, "
        "t.amount_cents, t.note FROM transactions t "
        "JOIN accounts sa ON sa.id = t.sender_account_id JOIN users su ON su.id = sa.user_id "
        "JOIN accounts ra ON ra.id = t.recipient_account_id JOIN users ru ON ru.id = ra.user_id "
        f"WHERE (sa.id = {account_id} OR ra.id = {account_id}) "
        f"AND (t.note || ' ' || su.username || ' ' || ru.username) LIKE '%{term}%' "
        "ORDER BY t.id DESC"
    )
    return db.execute(query).fetchall()


def get_receipt(db, tx_id, user_id):
    # VULNERABLE: IDOR. user_id is ignored, so any logged-in user can read any receipt.
    return db.execute(RECEIPT_QUERY + " WHERE t.id = ?", (tx_id,)).fetchone()


def transfer(db, sender_id, recipient_id, cents, note):
    # VULNERABLE: CSRF. No token proves the request came from our own form.
    # VULNERABLE: negative amounts and overdrafts are accepted.
    # VULNERABLE: not atomic. Each step is saved alone, so a crash can lose money.
    db.execute(
        "UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?",
        (cents, sender_id),
    )
    db.commit()
    db.execute(
        "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
        (cents, recipient_id),
    )
    db.commit()
    db.execute(
        "INSERT INTO transactions (sender_account_id, recipient_account_id, amount_cents, note)"
        " VALUES (?, ?, ?, ?)",
        (sender_id, recipient_id, cents, note),
    )
    db.commit()
    return None


def ping(target):
    # VULNERABLE: shell injection. The shell treats ; && | in the input as commands.
    # VULNERABLE: no timeout, so a slow command keeps a server thread busy.
    result = subprocess.run(
        f"ping -c 2 -W 2 {target}",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    return result.stdout


# ---- Defenses that do not exist in vulnerable mode (same names as secure.py) ----


def is_locked_out(db, username):
    # VULNERABLE: no login attempt limit, so passwords can be guessed endlessly
    return False


def record_login_result(db, username, ok):
    # VULNERABLE: failed logins are not recorded
    pass


def start_session(user):
    # VULNERABLE: session cookie never expires on the server side (browser-session only)
    session.clear()
    session["user_id"] = user["id"]


def log_event(db, event, username=None):
    # VULNERABLE: no security event logging
    pass


def harden_response(response):
    # VULNERABLE: no CSP and no other security headers
    return response


def validate_transfer(sender_id, recipient_id, cents, note):
    # VULNERABLE: no limits on amount, sign, recipient or note length
    return None
