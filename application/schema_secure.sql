-- Loads ONLY in secure mode, after schema.sql.
-- Runs before and after event such as INSERT, UPDATE, or DELETE
CREATE TRIGGER no_overdraft
BEFORE UPDATE OF account_balance ON accounts
WHEN NEW.balance_cents < 0 -- input validation
BEGIN
    SELECT RAISE(ABORT, 'insufficient funds');
END;

CREATE TRIGGER valid_transfer
BEFORE INSERT ON transactions
WHEN typeof(NEW.amount) <> 'integer'
  OR NEW.amount <= 0
  OR NEW.sender_account_id = NEW.recipient_account_id
  OR (SELECT account_status FROM accounts WHERE id = NEW.sender_account_id) = 1
BEGIN
    SELECT RAISE(ABORT, 'invalid transfer');
END;
