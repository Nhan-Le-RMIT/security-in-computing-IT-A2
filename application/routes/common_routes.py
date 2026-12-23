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

from ..db import get_db
from ..queries import to_cents
from .auth_routes import auth_bp

common_bp = Blueprint("common", __name__)


# Check for user id for all incoming requests
@common_bp.before_app_request
def load_user():
    user_id = session.get("user_id")

    # load user information to g object (dictionary)
    g.user = None
    if user_id is not None:
        g.user = (
            get_db()
            .execute("SELECT * FROM users WHERE id = ?", (user_id,))
            .fetchone()
        )


def security():
    """Get the code for the current MODE"""
    return current_app.extensions["security"]


def current_account():
    return (
        get_db()
        .execute("SELECT * FROM accounts WHERE user_id = ?", (g.user["id"],))
        .fetchone()
    )


def current_user():
    return (
        get_db()
        .execute("SELECT * FROM users WHERE id = ?", (g.user["id"],))
        .fetchone()
    )


# Default page
@common_bp.route("/")
def index():
    return redirect(url_for("customer.dashboard"))


# App-wide error handlers
@common_bp.app_errorhandler(HTTPException)
def http_error(error):
    if error.code == 403:
        security().log_event(
            get_db(), "access_denied", current_account()["account_number"]
        )
    return render_template(
        "common/error.html", code=error.code, message=error.name
    ), error.code


@common_bp.app_errorhandler(500)
def server_error(_error):
    return render_template(
        "common/error.html", code=500, message="Internal Server Error"
    ), 500


# After request
@common_bp.after_app_request
def csp_check(response):
    return security().csp_header(response)
