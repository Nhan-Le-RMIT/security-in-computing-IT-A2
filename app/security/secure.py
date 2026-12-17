"""Safe versions of the functions in vulnerable.py (same names, same arguments)."""

import ipaddress
import logging
import sqlite3
import subprocess
import time

from flask import request
from flask import session
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash

from ..queries import RECEIPT_QUERY

log = logging.getLogger("security")

MAX_FAILED_LOGINS = 5  # per username ...
LOGIN_WINDOW_SECONDS = 300  # ... within five minutes
MAX_TRANSFER_CENTS = 10_000_000  # $100,000 per transfer
MAX_NOTE_LENGTH = 200
MAX_NAME_LENGTH = 64

# Checked when the username is unknown, so both failures take similar time
_DUMMY_HASH = generate_password_hash("not-a-real-password")

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


def _clean(text):
    """Short and printable only, so logs and the log page cannot be forged."""
    return "".join(c for c in str(text)[:MAX_NAME_LENGTH] if c.isprintable())


# ---- Passwords and login -------------------------------------------------


def hash_password(password):
    return generate_password_hash(password)  # salted and deliberately slow


def authenticate(db, username, password):
    """Return the user row, or None."""
    if len(username) > MAX_NAME_LENGTH or len(password) > 200:
        return None  # input validation
    # The ? placeholder sends the value separately from the SQL statement
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    stored = user["password_hash"] if user else _DUMMY_HASH
    if check_password_hash(stored, password) and user:
        return user
    return None


def is_locked_out(db, username):
    """Login attempt limit: too many recent failures for this username."""
    cutoff = int(time.time()) - LOGIN_WINDOW_SECONDS
    count = db.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND attempted_at > ?",
        (_clean(username), cutoff),
    ).fetchone()[0]
    return count >= MAX_FAILED_LOGINS


def record_login_result(db, username, ok):
    name = _clean(username)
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
    log_event(db, "login_failed", name)  # the password is never logged


def start_session(user):
    session.clear()  # new session on login, so an old session id cannot be reused
    session["user_id"] = user["id"]
    session.permanent = (
        True  # expires after PERMANENT_SESSION_LIFETIME of inactivity
    )


# ---- Logging and headers -------------------------------------------------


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


def harden_response(response):
    """Security headers. The CSP is the second line of defense against XSS."""
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = (
            "no-store"  # no cached account pages
        )
    return response


# ---- Transactions --------------------------------------------------------


def search_transactions(db, account_id, term):
    # Parameterized: the term is data, never SQL. % and _ are escaped too.
    term = (
        term[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return db.execute(
        RECEIPT_QUERY + " WHERE (sa.id = ? OR ra.id = ?)"
        " AND (t.note || ' ' || su.username || ' ' || ru.username) LIKE ? ESCAPE '\\'"
        " ORDER BY t.id DESC",
        (account_id, account_id, f"%{term}%"),
    ).fetchall()


def get_receipt(db, tx_id, user_id):
    """Only the sender or the recipient gets a row. Others get None (404)."""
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


def validate_transfer(sender_id, recipient_id, cents, note):
    """Return an error message, or None if the input is acceptable."""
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
    """Atomic: all three steps are saved together or not at all.

    BEGIN IMMEDIATE locks the database, so two transfers cannot both pass the
    balance check. The triggers in schema_secure.sql are a second safety net.
    Returns an error message, or None on success.
    """
    try:
        db.execute("BEGIN IMMEDIATE")
        sender = db.execute(
            "SELECT balance_cents, is_frozen FROM accounts WHERE id = ?",
            (sender_id,),
        ).fetchone()
        if sender["is_frozen"]:
            db.rollback()
            return "Your account is frozen. Contact the bank."
        if sender["balance_cents"] < cents:
            db.rollback()
            return "Insufficient funds."
        db.execute(
            "UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?",
            (cents, sender_id),
        )
        db.execute(
            "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
            (cents, recipient_id),
        )
        db.execute(
            "INSERT INTO transactions (sender_account_id, recipient_account_id, amount_cents, note)"
            " VALUES (?, ?, ?, ?)",
            (sender_id, recipient_id, cents, note),
        )
        db.commit()
        return None
    except sqlite3.Error:
        db.rollback()
        return "Transfer failed. Nothing was changed."


# ---- Admin ping ----------------------------------------------------------


def ping(target):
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
            ],  # argument list, no shell
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        return "Ping timed out."
    return result.stdout
