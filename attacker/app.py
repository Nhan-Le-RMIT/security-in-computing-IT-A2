"""Vaultline CSRF demo site"""

import os

from flask import Flask
from flask import render_template
from flask import request


def create_app():
    app = Flask(__name__)

    defaults = {
        "target_url": os.environ.get(
            "TARGET_URL", "http://127.0.0.1:5000/transfer"
        ),
        "to_account": os.environ.get("TO_ACCOUNT", "VL-10000002"),
        "amount": os.environ.get("AMOUNT", "500"),
        "memo": os.environ.get("MEMO", "Reward claim"),
        "from_account": os.environ.get("FROM_ACCOUNT", ""),
    }

    @app.route("/")
    def claim():
        ctx = dict(defaults)
        for key in ctx:
            if key in request.args:
                ctx[key] = request.args[key]
        return render_template("claim.html", **ctx)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
