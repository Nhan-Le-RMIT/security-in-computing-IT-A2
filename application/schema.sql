PRAGMA foreign_keys = ON; -- force SQLite to enforce foreign key constraints

-- Reset at start up
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL UNIQUE,
    password      TEXT NOT NULL,  
    role          TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin'))
);

CREATE TABLE accounts (
    id               INTEGER PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id),
    account_number   TEXT NOT NULL UNIQUE,
    account_balance  INTEGER NOT NULL,
    account_status   INTEGER NOT NULL DEFAULT 0 CHECK (account_status IN ('frozen', 'locked', 'active', 'closed'))  -- admin tool
);

-- IDs are sequential, so /transactions/<id> is easy to guess (used in the IDOR demo).
-- The fix is the ownership check, not hiding the ID.
CREATE TABLE transactions (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_account_id    INTEGER NOT NULL REFERENCES accounts(id),
    recipient_account_id INTEGER NOT NULL REFERENCES accounts(id),
    status               TEXT NOT NULL DEFAULT 'Completed',
    amount               INTEGER NOT NULL,
    memo                 TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_tx_sender ON transactions(sender_account_id);
CREATE INDEX idx_tx_recipient ON transactions(recipient_account_id);

CREATE TABLE login_attempts (
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL,
    ip_address   TEXT NOT NULL,
    attempted_at INTEGER NOT NULL  -- Unix time
);

CREATE TABLE security_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event      TEXT NOT NULL,
    username   TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
