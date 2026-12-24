"""Admin routes"""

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

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


# Always check if the user accessing is admin
@admin_bp.before_request
def require_admin():
    user = getattr(cr.g, "user", None)
    if user is None:
        return redirect(url_for("auth.login"))
    if user["role"] != "admin":
        abort(403)  # Forbidden: logged in, but not an admin


@admin_bp.route("/management", methods=["GET", "POST"])
def management():
    db = get_db()

    if request.method == "POST":
        customer_id = request.form.get("customer_id", type=int)
        action = request.form.get("action")

        if not customer_id or not action:
            flash("Invalid action or customer ID.", "error")
            return redirect(url_for("admin.management"))

        # Prevent an admin from locking/freezing their own account
        if customer_id == cr.g.user["id"] and action != "active":
            flash("You cannot freeze or lock your own account.", "error")
            return redirect(url_for("admin.management"))

        db.execute(
            "UPDATE accounts SET account_status = ? WHERE user_id = ?",
            (action, customer_id),
        )
        db.commit()
        flash(f"Account status updated to {action}.", "success")
        return redirect(url_for("admin.management"))

    customers = db.execute(
        "SELECT u.id, u.username, u.role, a.account_number, a.account_balance, "
        "a.account_status, "
        "(SELECT COUNT(*) FROM login_attempts l WHERE l.username = u.username) AS failed_attempts "
        "FROM users u JOIN accounts a ON a.user_id = u.id ORDER BY u.id"
    ).fetchall()  # password hashes are deliberately not selected

    return render_template("admin/management.html", customers=customers)


@admin_bp.route("/diagnostic", methods=["GET", "POST"])
def diagnostic():
    target, output = "127.0.0.1", ""
    if request.method == "POST":
        target = request.form.get("target", "")
        output = cr.security().cmd_shell(target)
        cr.security().log_event(
            get_db(), "run command shell", cr.current_user()["username"]
        )
    return render_template(
        "admin/diagnostic.html", target=target, output=output
    )


@admin_bp.route("/security-log")
def security_log():
    events = (
        get_db()
        .execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 100")
        .fetchall()
    )
    return render_template("admin/security_log.html", events=events)
