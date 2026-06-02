"""
Password Manager Simulator - Flask Application Factory
======================================================

Creates and configures the Flask application.

EDUCATIONAL NOTE:
This is a simulator for learning purposes. It demonstrates real
cryptographic algorithms studied in the cybersecurity course:
- Classical ciphers (Atbash, Monoalphabetic, Multiplicative, Playfair)
- Modern ciphers (DES, AES)
- Hashing (MD5, SHA-256)
- Steganography (LSB)

Do NOT use this for real credential storage.
"""

import os
from flask import Flask


def create_app():
    """Application factory - creates and configures the Flask app."""
    app = Flask(__name__)

    # Secret key for Flask sessions (random on each startup)
    app.config['SECRET_KEY'] = os.urandom(32)

    # Database and config paths
    base_dir = os.path.dirname(os.path.dirname(__file__))
    app.config['VAULT_DB_PATH'] = os.path.join(base_dir, 'vault.db')
    app.config['AUTH_CONFIG_PATH'] = os.path.join(base_dir, 'config.json')

    # Session cookie settings
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

    # Register routes
    from app.routes import main_bp
    app.register_blueprint(main_bp)

    return app
