"""Customer Routes"""

from functools import wraps

from flask import Blueprint
from flask import abort
from flask import current_app
from flask import flash
from flask import g
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from werkzeug.exceptions import HTTPException

from ..db import get_db
from ..queries import to_cents
from . import common_routes as cr

customer_bp = Blueprint("customer", __name__)


# Check if the user is logged in
@customer_bp.before_request
def require_customer_login():
    if getattr(cr.g, "user", None) is None:
        return redirect(url_for("auth.login"))


# Dashboard
@customer_bp.route("/dashboard")
def dashboard():
    return render_template(
        "customer/dashboard.html",
        account=cr.current_account(),  # return a tuple
        user=cr.current_user(),
    )


@customer_bp.route("/transfer", methods=["GET", "POST"])
def transfer():
    db, sec = cr.get_db(), cr.security()
    account = cr.current_account()
    if request.method == "POST":
        recipient = db.execute(
            "SELECT id FROM accounts WHERE account_number = ?",
            (request.form.get("recipient", ""),),
        ).fetchone()

        cents = to_cents(request.form.get("amount", ""))
        memo = request.form.get("memo", "")

        if account["account_status"] != "active":
            error = "Your account is frozen. Contact the bank."
        elif recipient is None or cents is None:
            error = "Enter a valid recipient and amount."
        else:
            error = sec.validate_transfer(
                account["id"], recipient["id"], cents, memo
            )
            if error is None:
                error = sec.transfer(
                    db, account["id"], recipient["id"], cents, memo
                )

        if error:
            sec.log_event(db, "transfer_rejected", g.user["username"])
            flash(error, "warning")
        else:
            sec.log_event(db, "transfer_ok", g.user["username"])
            flash("Transfer completed.")
            return redirect(url_for("customer.transactions"))
    recipients = db.execute(
        "SELECT u.username, a.account_number FROM accounts a"
        " JOIN users u ON u.id = a.user_id WHERE a.id != ? ORDER BY a.id",
        (account["id"],),
    ).fetchall()
    return render_template(
        "customer/transfer.html", account=account, recipients=recipients
    )


@customer_bp.route("/transactions")
def transactions():
    term = request.args.get("q", "")
    rows = cr.security().search_transactions(
        cr.get_db(), cr.current_account()["id"], term
    )

    return render_template(
        "customer/transactions.html", transactions=rows, q=term
    )


@customer_bp.route("/transaction/<int:tx_id>")
def transaction(tx_id):
    tx = cr.security().get_receipt(get_db(), tx_id, g.user["id"])
    if tx is None:
        abort(404)
    return render_template("customer/transaction.html", tx=tx)
