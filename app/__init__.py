"""
Flask Application Factory.
"""
import os
from pathlib import Path
from flask import Flask
from config import get_config

# Project root is one level above this file (core-project/)
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(config_class=None):
    """Create and configure the Flask application."""
    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
        static_folder=str(PROJECT_ROOT / "static"),
    )

    # Load configuration
    cfg = config_class or get_config()
    app.config.from_object(cfg)

    # Ensure upload directory exists
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # Register blueprints
    from app.routes import main_bp, api_bp
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    return app
