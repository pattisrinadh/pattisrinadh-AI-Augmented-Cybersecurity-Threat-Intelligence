import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from werkzeug.exceptions import RequestEntityTooLarge

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from app.config import Config


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)

    if test_config is not None:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["RESULTS_DIR"], exist_ok=True)
    os.makedirs(app.config["REPORTS_DIR"], exist_ok=True)

    from app.database import init_db
    from app.routes import main

    init_db(app)
    app.register_blueprint(main)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_large_upload(error):
        from flask import render_template

        return (
            render_template(
                "error.html",
                message="The request is too large. CSV uploads must be 25 MB or smaller.",
            ),
            error.code,
        )

    return app
