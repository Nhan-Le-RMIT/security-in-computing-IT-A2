-- Extra database-level rules, loaded ONLY in secure mode, after schema.sql.
-- Second line of defense behind the Python input validation.

CREATE TRIGGER no_overdraft
BEFORE UPDATE OF balance_cents ON accounts
WHEN NEW.balance_cents < 0
BEGIN
    SELECT RAISE(ABORT, 'insufficient funds');
END;

CREATE TRIGGER valid_transfer
BEFORE INSERT ON transactions
WHEN typeof(NEW.amount_cents) <> 'integer'
  OR NEW.amount_cents <= 0
  OR NEW.sender_account_id = NEW.recipient_account_id
  OR (SELECT is_frozen FROM accounts WHERE id = NEW.sender_account_id) = 1
BEGIN
    SELECT RAISE(ABORT, 'invalid transfer');
END;
