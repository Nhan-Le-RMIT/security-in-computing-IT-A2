"""Routes shared by both modes."""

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

from .db import get_db
from .queries import to_cents

bp = Blueprint("main", __name__)


def security():
    return current_app.extensions["security"]


def current_username():
    return g.user["username"] if g.get("user") else "anonymous"


@bp.before_app_request
def load_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        g.user = (
            get_db()
            .execute("SELECT * FROM users WHERE id = ?", (user_id,))
            .fetchone()
        )


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Both modes: only the admin role may open these pages."""

    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def current_account():
    return (
        get_db()
        .execute("SELECT * FROM accounts WHERE user_id = ?", (g.user["id"],))
        .fetchone()
    )


@bp.app_errorhandler(HTTPException)
def http_error(error):
    if error.code == 403:
        security().log_event(get_db(), "access_denied", current_username())
    return render_template(
        "error.html", code=error.code, message=error.name
    ), error.code


@bp.app_errorhandler(500)
def server_error(_error):
    # No traceback or SQL error text is shown to the visitor
    return render_template(
        "error.html", code=500, message="Internal Server Error"
    ), 500


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        db, sec = get_db(), security()
        username = request.form.get("username", "")
        if sec.is_locked_out(
            db, username
        ):  # same message whether or not the user exists
            sec.log_event(db, "login_blocked", username)
            flash("Too many failed attempts. Try again in a few minutes.")
            return render_template("login.html"), 429
        user = sec.authenticate(db, username, request.form.get("password", ""))
        sec.record_login_result(db, username, user is not None)
        if user:
            sec.start_session(user)
            return redirect(url_for("main.dashboard"))
        flash("Wrong username or password.")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", account=current_account())


@bp.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    db, sec = get_db(), security()
    account = current_account()
    if request.method == "POST":
        recipient = db.execute(
            "SELECT id FROM accounts WHERE account_number = ?",
            (request.form.get("recipient", ""),),
        ).fetchone()
        cents = to_cents(request.form.get("amount", ""))
        note = request.form.get("note", "")
        if account["is_frozen"]:
            error = "Your account is frozen. Contact the bank."
        elif recipient is None or cents is None:
            error = "Enter a valid recipient and amount."
        else:
            error = sec.validate_transfer(
                account["id"], recipient["id"], cents, note
            )
            if error is None:
                error = sec.transfer(
                    db, account["id"], recipient["id"], cents, note
                )
        if error:
            sec.log_event(db, "transfer_rejected", g.user["username"])
            flash(error)
        else:
            sec.log_event(db, "transfer_ok", g.user["username"])
            flash("Money sent.")
            return redirect(
                url_for("main.history")
            )  # a refresh will not send twice
    recipients = db.execute(
        "SELECT u.username, a.account_number FROM accounts a"
        " JOIN users u ON u.id = a.user_id WHERE a.id != ? ORDER BY a.id",
        (account["id"],),
    ).fetchall()
    return render_template(
        "transfer.html", account=account, recipients=recipients
    )


@bp.route("/transactions")
@login_required
def history():
    term = request.args.get("q", "")
    rows = security().search_transactions(
        get_db(), current_account()["id"], term
    )
    return render_template("history.html", transactions=rows, q=term)


@bp.route("/transactions/<int:tx_id>")
@login_required
def receipt(tx_id):
    tx = security().get_receipt(get_db(), tx_id, g.user["id"])
    if tx is None:
        abort(404)
    return render_template("receipt.html", tx=tx)


@bp.route("/admin/customers")
@admin_required
def admin_customers():
    customers = (
        get_db()
        .execute(
            "SELECT u.id, u.username, u.role, a.account_number, a.balance_cents, a.is_frozen,"
            " (SELECT COUNT(*) FROM login_attempts l WHERE l.username = u.username) AS failed_attempts"
            " FROM users u JOIN accounts a ON a.user_id = u.id ORDER BY u.id"
        )
        .fetchall()
    )  # password hashes are deliberately not selected
    return render_template("admin_customers.html", customers=customers)


@bp.route("/admin/customers/<int:user_id>/freeze", methods=["POST"])
@admin_required
def admin_freeze(user_id):
    frozen = request.form.get("frozen")
    if frozen not in ("0", "1"):
        abort(400)
    db = get_db()
    changed = db.execute(
        "UPDATE accounts SET is_frozen = ? WHERE user_id = ?",
        (int(frozen), user_id),
    ).rowcount
    db.commit()
    if not changed:
        abort(404)
    security().log_event(
        db,
        "account_frozen" if frozen == "1" else "account_unfrozen",
        current_username(),
    )
    flash("Account frozen." if frozen == "1" else "Account unfrozen.")
    return redirect(url_for("main.admin_customers"))


@bp.route("/admin/customers/<int:user_id>/unlock", methods=["POST"])
@admin_required
def admin_unlock(user_id):
    db = get_db()
    user = db.execute(
        "SELECT username FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        abort(404)
    db.execute(
        "DELETE FROM login_attempts WHERE username = ?", (user["username"],)
    )
    db.commit()
    security().log_event(db, "login_unlocked", current_username())
    flash(f"Login unlocked for {user['username']}.")
    return redirect(url_for("main.admin_customers"))


@bp.route("/admin/ping", methods=["GET", "POST"])
@admin_required
def admin_ping():
    target, output = "127.0.0.1", ""
    if request.method == "POST":
        target = request.form.get("target", "")
        output = security().ping(target)
        security().log_event(get_db(), "admin_ping", current_username())
    return render_template("admin_ping.html", target=target, output=output)


@bp.route("/admin/log")
@admin_required
def admin_log():
    events = (
        get_db()
        .execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 100")
        .fetchall()
    )
    return render_template("admin_log.html", events=events)
