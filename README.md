# 🔐 Cipher-Lab — Password Manager Simulator

> **⚠️ EDUCATIONAL PROJECT** — Built as a cybersecurity course capstone. It implements real cryptographic algorithms from scratch and via industry libraries, but is **not** intended for production credential storage.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white" />
  <img src="https://img.shields.io/badge/PyCryptodome-AES%20%7C%20DES-FF6B6B?style=for-the-badge" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

---

## 📖 Overview

**Cipher-Lab** is a Flask web application that acts as a functional password manager while serving as an interactive cryptography laboratory. It lets you explore 8+ cryptographic algorithms — from ancient substitution ciphers to modern AES-256 — all within a polished, browser-based interface.

The project was built to demonstrate how each layer of a real password manager works:
- How **master passwords** are hashed and stored safely
- How **vault entries** are encrypted and decrypted on demand
- How **classical ciphers** work and why they are broken
- How **modern symmetric encryption** (AES) compares to legacy (DES)
- How **steganography** can hide data inside images invisibly

---

## ✨ Features

| Feature | Description |
|---|---|
| 🗄️ **Encrypted Vault** | Store, search, update, and delete credentials encrypted with AES-256-CBC |
| 🔬 **Cipher Demo Lab** | Interactive tool to encrypt/decrypt with all 6 ciphers, showing step-by-step output |
| 🖼️ **Steganography** | Hide and reveal secret messages inside PNG images using LSB encoding |
| 💪 **Strength Checker** | Real-time password scoring with entropy calculation and improvement tips |
| 🎲 **Password Generator** | CSPRNG-based generator using Python's `secrets` module |
| 📊 **Dashboard** | Vault statistics with strength breakdown and MD5/SHA-256 hash comparison |
| ⏱️ **Auto-lock** | Session times out after 5 minutes of inactivity |

---

## 🔐 Cryptography Implemented

### Classical Ciphers (Built from Scratch)

| Cipher | Type | Key | Notes |
|--------|------|-----|-------|
| **Atbash** | Substitution | None | Reverses the alphabet (A↔Z, B↔Y, …). No key needed — self-inverse. |
| **Monoalphabetic** | Substitution | Keyword string | Generates a shuffled alphabet from a keyword. Trivially broken by frequency analysis. |
| **Multiplicative** | Substitution | Integer (coprime to 26) | Multiplies each letter's index mod 26. Key must be coprime to 26. |
| **Playfair** | Digraph | Keyword string | Encrypts letter pairs using a 5×5 matrix. Much stronger than single-letter ciphers. |

### Modern Ciphers (via PyCryptodome)

| Cipher | Key Size | Mode | Notes |
|--------|----------|------|-------|
| **DES** | 56-bit (8 bytes) | CBC | ⚠️ **INSECURE** — included to show why 56-bit keys are broken. Demonstrated as a warning. |
| **AES-256** | 256-bit (32 bytes) | CBC | ✅ **Industry standard** — used to encrypt the actual vault. IV is randomly generated per encryption. |

### Hashing

| Algorithm | Output | Purpose in this app |
|-----------|--------|---------------------|
| **MD5** | 128-bit | Displayed on dashboard as a "broken hash" demo — shows why MD5 should never be used for passwords |
| **SHA-256** | 256-bit | Used for master password storage (with salt) and AES key derivation |

### Steganography

| Method | Carrier | Capacity |
|--------|---------|----------|
| **LSB Encoding** | PNG image | Up to ~(W × H × 3) / 8 characters |

Each pixel's least-significant bit is overwritten with one bit of the message. The image looks visually identical to the human eye.

---

## 🏛️ Security Model

```
Master Password (typed by user)
        │
        ├──► SHA-256 + Salt ──► Stored in config.json  (authentication)
        │
        └──► SHA-256 ──────────► AES-256 Key ──► Stored in Flask session
                                       │
                                       └──► AES-256-CBC Encrypt ──► vault.db
```

1. **Master password** is hashed with a random salt using SHA-256 and stored in `config.json`
2. **AES-256 key** is derived from the master password via SHA-256 at login time
3. **Vault passwords** are each encrypted with AES-256-CBC (random IV per entry) before being written to SQLite
4. **Parameterized SQL queries** prevent injection attacks throughout `vault.py`
5. **Session auto-lock** clears the in-memory AES key after 5 minutes of inactivity

---

## ⚠️ Known Limitations (Educational Context)

These are intentional simplifications made for clarity in a course project:

- **Key derivation:** SHA-256 is used instead of PBKDF2 or Argon2. In production, a slow KDF with iterations is mandatory to resist brute force.
- **CSRF protection:** Not implemented — kept simple for educational focus.
- **Session storage:** The AES key lives in a Flask signed cookie. Production systems use server-side sessions.
- **Classical ciphers:** All four classical ciphers are trivially breakable — they are included for learning, not security.
- **DES:** Only included to demonstrate why short key lengths are dangerous.

---

## 🗂️ Project Structure

```
password_manager/
├── run.py                          # Entry point — starts the Flask dev server
├── requirements.txt                # Python dependencies
├── vault.db                        # 🔒 Gitignored — SQLite credential store (created at runtime)
├── config.json                     # 🔒 Gitignored — Stores hashed master password (created at runtime)
│
└── app/
    ├── __init__.py                 # Flask application factory
    ├── routes.py                   # All page routes + REST API endpoints
    ├── vault.py                    # VaultManager — SQLite CRUD with AES encryption
    ├── strength.py                 # Password strength scorer + CSPRNG generator
    │
    ├── ciphers/
    │   ├── classical.py            # Atbash, Monoalphabetic, Multiplicative, Playfair (from scratch)
    │   ├── modern.py               # DES, AES-256-CBC (PyCryptodome)
    │   ├── hashing.py              # MD5, SHA-256 with salting (hashlib)
    │   └── steganography.py        # LSB encode/decode (Pillow)
    │
    ├── templates/                  # Jinja2 HTML templates
    │   ├── base.html               # Shared layout, nav, session handling
    │   ├── login.html / setup.html # Authentication pages
    │   ├── dashboard.html          # Stats + hash display
    │   ├── vault.html              # Credential manager
    │   ├── encrypt_demo.html       # Cipher lab
    │   ├── steganography.html      # Image LSB tool
    │   ├── strength.html           # Password checker
    │   └── generator.html          # Password generator
    │
    └── static/
        ├── css/style.css           # Application styles
        └── js/app.js               # Frontend logic
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- pip

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/Osa2ma/Cipher-lab.git
cd Cipher-lab/password_manager

# 2. (Recommended) Create a virtual environment
python -m venv venv
source venv/bin/activate      # Linux/macOS
venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the development server
python run.py
```

Open [http://localhost:5000](http://localhost:5000) in your browser.

On first launch you'll be prompted to create a master password — this initializes `config.json` and `vault.db` locally (both are gitignored).

---

## 🧰 Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python 3.10+, Flask |
| **Symmetric Encryption** | PyCryptodome (AES-256-CBC, DES-CBC) |
| **Hashing** | hashlib (MD5, SHA-256 + salting) |
| **Image Processing** | Pillow (LSB steganography) |
| **Database** | SQLite (via Python `sqlite3`) |
| **Frontend** | Vanilla HTML / CSS / JavaScript |
| **Templating** | Jinja2 |

---

## 📚 Learning Objectives

This project was designed to give hands-on experience with:

- ✅ Implementing classical substitution ciphers from mathematical definitions
- ✅ Understanding why classical ciphers are broken (frequency analysis, known plaintext)
- ✅ Using block ciphers correctly (CBC mode, random IV, PKCS7 padding)
- ✅ Understanding the difference between hashing and encryption
- ✅ Demonstrating why MD5 is unsafe and DES key lengths are insufficient
- ✅ Applying steganography to hide data in image pixel channels
- ✅ Building a real authentication flow (salted hash storage + session management)

---

## 📄 License

MIT License — free to use for educational purposes.
