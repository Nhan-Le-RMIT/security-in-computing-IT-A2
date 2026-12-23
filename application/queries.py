"""SQL and input parsing shared by both modes. Nothing here uses raw user input."""

from decimal import Decimal

RECEIPT_QUERY = (
    "SELECT t.id, t.created_at, t.status, t.amount, t.memo,"
    " su.username AS from_user, sa.account_number AS from_account,"
    " ru.username AS to_user, ra.account_number AS to_account"
    " FROM transactions t"
    " JOIN accounts sa ON sa.id = t.sender_account_id JOIN users su ON su.id = sa.user_id"
    " JOIN accounts ra ON ra.id = t.recipient_account_id JOIN users ru ON ru.id = ra.user_id"
)


MAX_CENTS = 10**12  # keeps totals inside what SQLite can store exactly


def to_cents(text):
    try:
        cents = Decimal(text) * 100
        if cents != cents.to_integral_value() or abs(cents) > MAX_CENTS:
            return None
        return int(cents)
    except ArithmeticError, ValueError:
        return None
