"""Code that runs on secured website"""

import ipaddress
import logging
import os
import sqlite3
import subprocess
import time

from flask import render_template
from flask import request
from flask import session
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect
from flask_wtf.csrf import generate_csrf
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash

from .. import db
from ..queries import RECEIPT_QUERY

log = logging.getLogger("SECURITY")

MAX_FAILED_LOGINS = 5
LOGIN_WINDOW_SECONDS = 300
MAX_TRANSFER_CENTS = 10_000_000
MAX_NOTE_LENGTH = 200
MAX_NAME_LENGTH = 64


# DATABASE QUERIES


def authenticate(db, username, password):
    if len(username) > MAX_NAME_LENGTH or len(password) > 200:
        return None, None, None  # input validation

    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    if user is None:
        return None, None, None

    if check_password_hash(user["password"], password):
        return user, None, None

    return None, None, None


def search_transactions(db, account_id, term):
    # Parameterized
    term = (
        term[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return db.execute(
        RECEIPT_QUERY + " WHERE (sa.id = ? OR ra.id = ?)"
        " AND (t.memo || ' ' || su.username || ' ' || ru.username) LIKE ? ESCAPE '\\'"
        " ORDER BY t.id DESC",
        (account_id, account_id, f"%{term}%"),
    ).fetchall()


# NETWORK DIAGNOSTICS


def cmd_shell(target):
    try:
        address = ipaddress.IPv4Address(
            target.strip()
        )  # only a plain IPv4 address passes
    except ValueError:
        return "Rejected: enter a valid IPv4 address, such as 127.0.0.1."
    try:
        result = subprocess.run(
            [
                "ping",
                "-c",
                "2",
                "-W",
                "2",
                str(address),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        return "Ping timed out."
    return result.stdout


# LOGGING AND SESSION MANAGEMENT


def hash_password(password):
    return generate_password_hash(password)


def is_locked_out(db, username):
    cutoff = int(time.time()) - LOGIN_WINDOW_SECONDS
    count = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND attempted_at > ?",
        (_clean(username), cutoff),
    ).fetchone()[0]
    return count >= MAX_FAILED_LOGINS


def record_login_attempt(db, username, ok):
    """Record the login attempt"""
    # Sanitize username
    name = _clean(username)

    # Remove all login attempt if successful
    if ok:
        db.execute("DELETE FROM login_attempts WHERE username = ?", (name,))
        db.commit()
        log_event(db, "login_ok", name)
        return

    now = int(time.time())

    db.execute(
        "DELETE FROM login_attempts WHERE attempted_at <= ?",
        (now - LOGIN_WINDOW_SECONDS,),
    )
    db.execute(
        "INSERT INTO login_attempts (username, ip_address, attempted_at) VALUES (?, ?, ?)",
        (name, request.remote_addr or "unknown", now),
    )
    db.commit()

    log_event(db, "login_failed", name)


def start_session(user):
    session.clear()  # new session on login
    session["user_id"] = user["id"]
    session["role"] = user["role"]
    session.permanent = (
        True  # expires after PERMANENT_SESSION_LIFETIME of inactivity
    )


# RECORD ACCESS


def get_receipt(db, tx_id, user_id):
    row = db.execute(
        RECEIPT_QUERY
        + " WHERE t.id = ? AND (sa.user_id = ? OR ra.user_id = ?)",
        (tx_id, user_id, user_id),
    ).fetchone()
    if (
        row is None
        and db.execute(
            "SELECT 1 FROM transactions WHERE id = ?", (tx_id,)
        ).fetchone()
    ):
        log_event(
            db,
            "receipt_denied",
            db.execute(
                "SELECT username FROM users WHERE id = ?", (user_id,)
            ).fetchone()["username"],
        )
    return row


# REQUEST VERIFICATION


def csrf_check(app):
    CSRFProtect(app)

    @app.errorhandler(CSRFError)
    def csrf_failed(_error):
        name = "anonymous"
        if session.get("user_id"):
            row = (
                db.get_db()
                .execute(
                    "SELECT username FROM users WHERE id = ?",
                    (session["user_id"],),
                )
                .fetchone()
            )
            name = row["username"] if row else name
        log_event(db.get_db(), "csrf_blocked", name)
        return render_template(
            "common/error.html",
            code=400,
            message="Blocked: missing or invalid CSRF token",
        ), 400


def csrf_token():
    return generate_csrf()


# BROWSER RESPONSE SETTINGS


def csp_header(response):
    CSP = "default-src 'none'; style-src 'self'; img-src 'self'; "
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = (
            "no-store"  # no cached account pages
        )
    return response


# MONEY TRANSFER


def validate_transfer(sender_id, recipient_id, cents, note):
    if cents <= 0:
        return "Amount must be greater than zero."
    if cents > MAX_TRANSFER_CENTS:
        return "Amount is above the transfer limit."
    if sender_id == recipient_id:
        return "You cannot send money to yourself."
    if len(note) > MAX_NOTE_LENGTH or not note.isprintable():
        return f"Note: up to {MAX_NOTE_LENGTH} characters, one line, no control characters."
    return None


def transfer(db, sender_id, recipient_id, cents, note):
    try:
        db.execute("BEGIN IMMEDIATE")
        sender = db.execute(
            "SELECT account_balance, account_status FROM accounts WHERE id = ?",
            (sender_id,),
        ).fetchone()
        if sender["account_status"] != "active":
            db.rollback()
            return "Your account is frozen. Contact the bank."
        if sender["account_balance"] < cents:
            db.rollback()
            return "Insufficient funds."
        db.execute(
            "UPDATE accounts SET account_balance = account_balance - ? WHERE id = ?",
            (cents, sender_id),
        )
        db.execute(
            "UPDATE accounts SET account_balance = account_balance + ? WHERE id = ?",
            (cents, recipient_id),
        )
        db.execute(
            "INSERT INTO transactions (sender_account_id, recipient_account_id, amount, memo)"
            " VALUES (?, ?, ?, ?)",
            (sender_id, recipient_id, cents, note),
        )
        db.commit()
        return None
    except sqlite3.Error:
        db.rollback()
        return "Transfer failed. Nothing was changed."


# ACTIVITY LOGGING


def log_event(db, event, username=None):
    name = _clean(username or "anonymous")
    ip = request.remote_addr or "unknown"
    log.warning(
        "SECURITY event=%s user=%s ip=%s", event, name, ip
    )  # docker compose logs
    db.execute(
        "INSERT INTO security_events (event, username, ip_address) VALUES (?, ?, ?)",
        (event, name, ip),
    )
    db.commit()


def _clean(text):
    """Short and printable only, so logs and the log page cannot be forged."""
    return "".join(c for c in str(text)[:MAX_NAME_LENGTH] if c.isprintable())
