"""Application entry point for Vaultline"""

import logging

# Flask's files
from flask import Flask
from flask import render_template
from flask import session
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect

# My files
from . import db
from .config import load_config
from .routes.admin_routes import admin_bp
from .routes.auth_routes import auth_bp
from .routes.common_routes import common_bp
from .routes.customer_routes import customer_bp
from .security import get_security

# Transfer the currency into VND
# def format_money(cents):
#     sign = "-" if cents < 0 else ""
#     dollars, rest = divmod(abs(cents), 1000)
#     return f"{sign}{dollars:,}.{rest:03d} VND"


def create_app(mode=None, database=None):
    app = Flask(__name__)

    # Update Mode
    app.config.update(load_config(mode))

    # Update database
    if database:
        app.config["DATABASE"] = database

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(name)s %(message)s"
    )

    # Determine the security level to use
    security = get_security(app.config["MODE"])

    app.extensions["security"] = security

    # Initialize database
    db.init_app(app)

    # Register my routes
    app.register_blueprint(common_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(customer_bp)
    app.register_blueprint(admin_bp)

    # Format money
    # app.add_template_filter(format_money, name="money")

    # Check for CSRF token in the request
    security.csrf_check(app)

    # Inject the mode into every file
    @app.context_processor
    def global_template():
        return {
            "mode": app.config["MODE"],
            "currency": {"code": "VND", "symbol": "₫", "decimals": 0},
            "csrf_token": app.extensions["security"].csrf_token(),
        }

    return app


# if __name__ == "__main__":
#     app = create_app()
#     app.run(host="127.0.0.1", port=5000, debug=False)
