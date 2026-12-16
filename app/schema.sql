-- Shared schema, loaded in BOTH modes. Money is stored as integer cents.
PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,  -- vulnerable: SHA-256 hex; secure: Werkzeug salted hash
    role          TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin'))
);

CREATE TABLE accounts (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id),
    account_number TEXT NOT NULL UNIQUE,
    balance_cents  INTEGER NOT NULL,
    is_frozen      INTEGER NOT NULL DEFAULT 0 CHECK (is_frozen IN (0, 1))  -- admin tool
);

-- IDs are sequential, so /transactions/<id> is easy to guess (used in the IDOR demo).
-- The fix is the ownership check, not hiding the ID.
CREATE TABLE transactions (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_account_id    INTEGER NOT NULL REFERENCES accounts(id),
    recipient_account_id INTEGER NOT NULL REFERENCES accounts(id),
    amount_cents         INTEGER NOT NULL,
    note                 TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_tx_sender ON transactions(sender_account_id);
CREATE INDEX idx_tx_recipient ON transactions(recipient_account_id);

-- Failed logins, used by the secure mode attempt limit. No passwords stored.
CREATE TABLE login_attempts (
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL,
    ip_address   TEXT NOT NULL,
    attempted_at INTEGER NOT NULL  -- Unix time
);

-- Shown in the admin log viewer, written in secure mode only. No passwords stored.
CREATE TABLE security_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event      TEXT NOT NULL,
    username   TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
