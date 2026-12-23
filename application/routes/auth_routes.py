"""Authentication routes"""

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

auth_bp = Blueprint("auth", __name__)


# Login handler
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    # Check if request method is POST
    if request.method == "POST":
        db, sec = cr.get_db(), cr.security()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Login limit
        if sec.is_locked_out(db, username):
            sec.log_event(db, "login_blocked", username)
            flash("Too many failed attempts. Try again in a few minutes.")
            return render_template("auth/login.html"), 429

        user, error, level = sec.authenticate(
            db, username, request.form.get("password", "")
        )

        if error:
            flash(error, level)
            return render_template("auth/login.html")

        if user is None:
            flash("Invalid username or password.", "error")
            sec.record_login_attempt(db, username, user is None)
            return render_template("auth/login.html")

        sec.record_login_attempt(db, username, user is not None)

        # Successful login
        if user:
            sec.start_session(user)
            return redirect(url_for("customer.dashboard"))

        flash("Wrong username or password.")
    return render_template("auth/login.html")


# Logout handler
@auth_bp.route("/logout", methods=["POST", "GET"])
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
