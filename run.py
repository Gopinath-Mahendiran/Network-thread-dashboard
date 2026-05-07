#!/usr/bin/env python3
"""
Entry point for the Flask IDS Dashboard.

Usage:
    python3 run.py                     # development (debug=True)
    FLASK_ENV=production python3 run.py
"""
# Load .env FIRST so all os.getenv() calls in config.py see the values.
from dotenv import load_dotenv
load_dotenv()

import os
from app import create_app
from config import get_config

cfg = get_config()
app = create_app(cfg)

if __name__ == "__main__":
    app.run(
        host=cfg.HOST,
        port=cfg.PORT,
        debug=cfg.DEBUG,
    )
