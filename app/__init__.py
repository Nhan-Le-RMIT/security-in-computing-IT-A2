"""Application factory."""

import logging

from flask import Flask
from flask import render_template
from flask import session
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect

from . import db
from . import routes
from .config import load_config
from .security import get_security


def format_money(cents):
    sign = "-" if cents < 0 else ""
    dollars, rest = divmod(abs(cents), 100)
    return f"{sign}${dollars:,}.{rest:02d}"


def create_app(mode=None, database=None):
    app = Flask(__name__)
    app.config.update(load_config(mode))
    if database:
        app.config["DATABASE"] = database  # used by tests

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(name)s %(message)s"
    )
    security = get_security(app.config["MODE"])
    app.extensions["security"] = security
    db.init_app(app)
    app.register_blueprint(routes.bp)
    app.add_template_filter(format_money, "money")
    app.after_request(security.harden_response)  # headers: secure mode only

    if app.config["MODE"] == "secure":
        CSRFProtect(app)  # every POST needs a valid token

        @app.errorhandler(CSRFError)
        def csrf_failed(_error):
            name = "anonymous"
            if session.get("user_id"):
                row = (
                    db.get_db()
                    .execute(
                        "SELECT username FROM users WHERE id = ?",
                        (session["user_id"],),
                    )
                    .fetchone()
                )
                name = row["username"] if row else name
            security.log_event(db.get_db(), "csrf_blocked", name)
            return render_template(
                "error.html",
                code=400,
                message="Blocked: missing or invalid CSRF token",
            ), 400

    @app.context_processor
    def show_mode():
        return {"mode": app.config["MODE"]}  # shown on every page

    return app
