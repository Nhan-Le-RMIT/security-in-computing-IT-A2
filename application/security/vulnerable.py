"""Code that runs on vulnerable website"""

import hashlib
import sqlite3
import subprocess

from flask import session

from ..queries import RECEIPT_QUERY

# DATABASE QUERIES


def authenticate(db, username, password):
    password = hash_password(password)
    query = (
        f"SELECT * FROM users WHERE (username = '{username}' OR email = '{username}') "
        f"AND password = '{password}'"
    )
    try:
        user = db.execute(query).fetchone()
        return user, None, None
    except sqlite3.Error as err:
        error_msg = (
            f"Database error [{type(err).__name__}] "
            f"({err.sqlite_errorname}, code {err.sqlite_errorcode}): {err} "
            f"| Query: {query}"
        )
        return None, error_msg, "error"


def search_transactions(db, account_id, term):
    query = (
        "SELECT t.id, t.created_at, su.username AS sender, ru.username AS recipient, "
        "t.status, t.amount, t.memo FROM transactions t "
        "JOIN accounts sa ON sa.id = t.sender_account_id JOIN users su ON su.id = sa.user_id "
        "JOIN accounts ra ON ra.id = t.recipient_account_id JOIN users ru ON ru.id = ra.user_id "
        f"WHERE (sa.id = {account_id} OR ra.id = {account_id}) "
        f"AND (t.memo || ' ' || su.username || ' ' || ru.username) LIKE '%{term}%' "
        "ORDER BY t.id DESC"
    )
    try:
        return db.execute(query).fetchall()
    except sqlite3.OperationalError:
        return []


# NETWORK DIAGNOSTICS


def cmd_shell(target):
    result = subprocess.run(
        f"ping -c 2 -W 2 {target}",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    return result.stdout


# LOGIN AND SESSION MANAGEMENT


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def is_locked_out(db, username):
    return False


def record_login_attempt(db, username, ok):
    pass


def start_session(user):
    session.clear()
    session["user_id"] = user["id"]
    session["role"] = user["role"]


# RECORD ACCESS


def get_receipt(db, tx_id, user_id):
    return db.execute(RECEIPT_QUERY + " WHERE t.id = ?", (tx_id,)).fetchone()


# REQUEST VERIFICATION


def csrf_check(app):
    pass


def csrf_token():
    pass


# BROWSER RESPONSE SETTINGS


def csp_header(response):
    return response


# MONEY TRANSFERS


def validate_transfer(sender_id, recipient_id, cents, memo):
    return None


def transfer(db, sender_id, recipient_id, cents, memo):
    db.execute(
        "UPDATE accounts SET account_balance = account_balance - ? WHERE id = ?",
        (cents, sender_id),
    )
    db.commit()
    db.execute(
        "UPDATE accounts SET account_balance = account_balance + ? WHERE id = ?",
        (cents, recipient_id),
    )
    db.commit()
    db.execute(
        "INSERT INTO transactions (sender_account_id, recipient_account_id, amount, memo)"
        " VALUES (?, ?, ?, ?)",
        (sender_id, recipient_id, cents, memo),
    )
    db.commit()
    return None


# ACTIVITY LOGGING


def log_event(db, event, username=None):
    pass
