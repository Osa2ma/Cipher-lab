import os
import json
import base64
import io

from flask import (
    Blueprint, render_template, request, jsonify,
    session, redirect, url_for, send_file, current_app,
)

from app.ciphers.hashing import hash_md5, hash_sha256, hash_with_salt, verify_salted_hash
from app.ciphers.modern import derive_aes_key, aes_encrypt, aes_decrypt, des_encrypt, des_decrypt, derive_des_key
from app.ciphers.classical import (
    atbash_encrypt, atbash_decrypt,
    monoalphabetic_encrypt, monoalphabetic_decrypt, get_mono_alphabet,
    multiplicative_encrypt, multiplicative_decrypt,
    playfair_encrypt, playfair_decrypt, get_playfair_matrix,
)
from app.ciphers.steganography import encode_message_from_bytes, decode_message_from_bytes
from app.vault import VaultManager
from app.strength import assess, generate_password

main_bp = Blueprint('main', __name__)


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _get_vault() -> VaultManager:
    db_path = current_app.config['VAULT_DB_PATH']
    key = bytes.fromhex(session['aes_key'])
    return VaultManager(db_path, key)


def _load_config() -> dict:
    path = current_app.config['AUTH_CONFIG_PATH']
    if os.path.exists(path):
        with open(path, 'r') as f:
            return json.load(f)
    return None


def _save_config(data: dict):
    path = current_app.config['AUTH_CONFIG_PATH']
    with open(path, 'w') as f:
        json.dump(data, f, indent=2)


# ═══════════════════════════════════════════════════════════════════════════
# PAGE ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/')
def index():
    if 'aes_key' in session:
        return redirect(url_for('main.dashboard'))
    config = _load_config()
    if config:
        return redirect(url_for('main.login'))
    return redirect(url_for('main.setup'))


@main_bp.route('/login')
def login():
    if 'aes_key' in session:
        return redirect(url_for('main.dashboard'))
    return render_template('login.html')


@main_bp.route('/setup')
def setup():
    return render_template('setup.html')


@main_bp.route('/dashboard')
def dashboard():
    if 'aes_key' not in session:
        return redirect(url_for('main.login'))
    return render_template('dashboard.html')


@main_bp.route('/vault')
def vault():
    if 'aes_key' not in session:
        return redirect(url_for('main.login'))
    return render_template('vault.html')


@main_bp.route('/encrypt-demo')
def encrypt_demo():
    return render_template('encrypt_demo.html')


@main_bp.route('/steganography')
def steganography():
    if 'aes_key' not in session:
        return redirect(url_for('main.login'))
    return render_template('steganography.html')


@main_bp.route('/generator')
def generator():
    return render_template('generator.html')


@main_bp.route('/strength')
def strength_page():
    return render_template('strength.html')


# ═══════════════════════════════════════════════════════════════════════════
# AUTH API
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/api/setup', methods=['POST'])
def api_setup():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    password = data.get('password', '')
    confirm = data.get('confirm', '')

    if not password:
        return jsonify({'success': False, 'message': 'Password is required.'}), 400
    if password != confirm:
        return jsonify({'success': False, 'message': 'Passwords do not match.'}), 400

    # Check strength
    strength = assess(password)
    if strength['label'] in ('Very Weak', 'Weak'):
        return jsonify({
            'success': False,
            'message': f'Password is too weak ({strength["label"]}). Use a stronger password.',
            'strength': strength,
        }), 400

    # Check if already set up
    config = _load_config()
    if config:
        return jsonify({'success': False, 'message': 'Already set up.'}), 400

    # Hash with salted SHA-256 for storage
    salted_hash = hash_with_salt(password)

    # Also compute MD5 and plain SHA-256 for educational display
    _save_config({
        'password_hash': salted_hash,
        'md5_demo': hash_md5(password),
        'sha256_demo': hash_sha256(password),
    })

    # Derive AES key and store in session
    aes_key = derive_aes_key(password)
    session['aes_key'] = aes_key.hex()
    session['master_md5'] = hash_md5(password)
    session['master_sha256'] = hash_sha256(password)

    return jsonify({'success': True, 'message': 'Master password created.'})


@main_bp.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    password = data.get('password', '')
    if not password:
        return jsonify({'success': False, 'message': 'Password is required.'}), 400

    config = _load_config()
    if not config:
        return jsonify({'success': False, 'message': 'No master password set. Please run setup.'}), 400

    # Verify against stored salted SHA-256 hash
    if verify_salted_hash(password, config['password_hash']):
        aes_key = derive_aes_key(password)
        session['aes_key'] = aes_key.hex()
        session['master_md5'] = hash_md5(password)
        session['master_sha256'] = hash_sha256(password)
        return jsonify({'success': True, 'message': 'Vault unlocked.'})
    else:
        return jsonify({'success': False, 'message': 'Incorrect master password.'}), 401


@main_bp.route('/api/logout', methods=['POST'])
def api_logout():
    """Lock the vault - clear session."""
    session.clear()
    return jsonify({'success': True, 'message': 'Vault locked.'})


@main_bp.route('/api/auth/status', methods=['GET'])
def api_auth_status():
    """Check auth state."""
    config = _load_config()
    return jsonify({
        'is_setup': config is not None,
        'is_unlocked': 'aes_key' in session,
    })


# ═══════════════════════════════════════════════════════════════════════════
# VAULT API
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/api/vault', methods=['GET'])
def api_vault_list():
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    vault = _get_vault()
    search = request.args.get('search', '').strip()
    entries = vault.search(search) if search else vault.list_entries()
    return jsonify({'success': True, 'entries': entries})


@main_bp.route('/api/vault', methods=['POST'])
def api_vault_add():
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    service = data.get('service', '').strip()
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not service or not username or not password:
        return jsonify({'success': False, 'message': 'All fields are required.'}), 400

    vault = _get_vault()
    entry_id = vault.add_entry(service, username, password)
    strength = assess(password)

    return jsonify({
        'success': True,
        'message': f'Credential for "{service}" added.',
        'entry_id': entry_id,
        'strength': strength,
    })


@main_bp.route('/api/vault/<int:entry_id>/reveal', methods=['POST'])
def api_vault_reveal(entry_id):
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    vault = _get_vault()
    entry = vault.get_entry(entry_id)

    if entry is None:
        return jsonify({'success': False, 'message': 'Not found.'}), 404

    return jsonify({
        'success': True,
        'password': entry['password'],
    })


@main_bp.route('/api/vault/<int:entry_id>', methods=['PUT'])
def api_vault_update(entry_id):
    """Update a credential."""
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    vault = _get_vault()
    updated = vault.update_entry(
        entry_id,
        service=data.get('service'),
        username=data.get('username'),
        password=data.get('password'),
    )

    if updated:
        return jsonify({'success': True, 'message': 'Updated.'})
    return jsonify({'success': False, 'message': 'Not found.'}), 404


@main_bp.route('/api/vault/<int:entry_id>', methods=['DELETE'])
def api_vault_delete(entry_id):
    """Delete a credential."""
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    vault = _get_vault()
    deleted = vault.delete_entry(entry_id)
    if deleted:
        return jsonify({'success': True, 'message': 'Deleted.'})
    return jsonify({'success': False, 'message': 'Not found.'}), 404


@main_bp.route('/api/vault/stats', methods=['GET'])
def api_vault_stats():
    """Dashboard statistics - decrypts all passwords to compute strength."""
    if 'aes_key' not in session:
        return jsonify({'success': False, 'message': 'Locked.'}), 401

    vault = _get_vault()
    entries = vault.list_entries()
    total = len(entries)
    strong = weak = 0
    total_score = 0
    recent = []

    for meta in entries:
        try:
            full = vault.get_entry(meta['id'])
            if full:
                s = assess(full['password'])
                entry_data = {
                    **meta,
                    'strength_score': s['score'],
                    'strength_label': s['label'],
                }
                recent.append(entry_data)
                total_score += s['score']
                if s['label'] in ('Strong', 'Very Strong'):
                    strong += 1
                elif s['label'] in ('Very Weak', 'Weak'):
                    weak += 1
        except Exception:
            recent.append({**meta, 'strength_score': 0, 'strength_label': 'Unknown'})

    return jsonify({
        'success': True,
        'stats': {
            'total': total,
            'strong': strong,
            'weak': weak,
            'avg_score': round(total_score / total) if total else 0,
        },
        'recent': recent[:10],
        'hashes': {
            'md5': session.get('master_md5', ''),
            'sha256': session.get('master_sha256', ''),
        },
    })


# ═══════════════════════════════════════════════════════════════════════════
# CIPHER DEMO API
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    text = data.get('text', '')
    cipher = data.get('cipher', '')
    key = data.get('key', '')

    if not text:
        return jsonify({'success': False, 'message': 'Text is required.'}), 400

    try:
        extra = {}

        if cipher == 'atbash':
            result = atbash_encrypt(text)
        elif cipher == 'monoalphabetic':
            if not key:
                return jsonify({'success': False, 'message': 'Key is required.'}), 400
            result = monoalphabetic_encrypt(text, key)
            extra['alphabet'] = get_mono_alphabet(key)
        elif cipher == 'multiplicative':
            try:
                key_int = int(key)
            except (ValueError, TypeError):
                return jsonify({'success': False, 'message': 'Key must be an integer.'}), 400
            result = multiplicative_encrypt(text, key_int)
        elif cipher == 'playfair':
            if not key:
                return jsonify({'success': False, 'message': 'Key is required.'}), 400
            result = playfair_encrypt(text, key)
            extra['matrix'] = get_playfair_matrix(key)
        elif cipher == 'des':
            pwd = key or 'demopass'
            des_key = derive_des_key(pwd)
            cipher_bytes = des_encrypt(text, des_key)
            result = base64.b64encode(cipher_bytes).decode('utf-8')
            extra['warning'] = 'DES is INSECURE (56-bit key). Use AES instead.'
        elif cipher == 'aes':
            pwd = key or 'demopass'
            aes_key = derive_aes_key(pwd)
            cipher_bytes = aes_encrypt(text, aes_key)
            result = base64.b64encode(cipher_bytes).decode('utf-8')
        else:
            return jsonify({'success': False, 'message': f'Unknown cipher: {cipher}'}), 400

        return jsonify({'success': True, 'result': result, **extra})

    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': f'Encryption error: {str(e)}'}), 500


@main_bp.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    """Decrypt text with the chosen cipher."""
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400

    text = data.get('text', '')
    cipher = data.get('cipher', '')
    key = data.get('key', '')

    if not text:
        return jsonify({'success': False, 'message': 'Text is required.'}), 400

    try:
        extra = {}

        if cipher == 'atbash':
            result = atbash_decrypt(text)
        elif cipher == 'monoalphabetic':
            if not key:
                return jsonify({'success': False, 'message': 'Key is required.'}), 400
            result = monoalphabetic_decrypt(text, key)
        elif cipher == 'multiplicative':
            try:
                key_int = int(key)
            except (ValueError, TypeError):
                return jsonify({'success': False, 'message': 'Key must be an integer.'}), 400
            result = multiplicative_decrypt(text, key_int)
        elif cipher == 'playfair':
            if not key:
                return jsonify({'success': False, 'message': 'Key is required.'}), 400
            result = playfair_decrypt(text, key)
        elif cipher == 'des':
            pwd = key or 'demopass'
            des_key = derive_des_key(pwd)
            cipher_bytes = base64.b64decode(text)
            result = des_decrypt(cipher_bytes, des_key)
            extra['warning'] = 'DES is INSECURE.'
        elif cipher == 'aes':
            pwd = key or 'demopass'
            aes_key_val = derive_aes_key(pwd)
            cipher_bytes = base64.b64decode(text)
            result = aes_decrypt(cipher_bytes, aes_key_val)
        else:
            return jsonify({'success': False, 'message': f'Unknown cipher: {cipher}'}), 400

        return jsonify({'success': True, 'result': result, **extra})

    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': f'Decryption error: {str(e)}'}), 500


# ═══════════════════════════════════════════════════════════════════════════
# STRENGTH & GENERATOR API
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/api/strength', methods=['POST'])
def api_strength():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'message': 'Invalid request.'}), 400
    password = data.get('password', '')
    result = assess(password)
    return jsonify({'success': True, 'strength': result})


@main_bp.route('/api/generate', methods=['POST'])
def api_generate():
    data = request.get_json() or {}
    try:
        password = generate_password(
            length=data.get('length', 20),
            lowercase=data.get('lowercase', True),
            uppercase=data.get('uppercase', True),
            digits=data.get('digits', True),
            symbols=data.get('symbols', True),
        )
        strength = assess(password)
        return jsonify({'success': True, 'password': password, 'strength': strength})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400


# ═══════════════════════════════════════════════════════════════════════════
# STEGANOGRAPHY API
# ═══════════════════════════════════════════════════════════════════════════

@main_bp.route('/api/steg/encode', methods=['POST'])
def api_steg_encode():
    if 'image' not in request.files or 'message' not in request.form:
        return jsonify({'success': False, 'message': 'Image and message are required.'}), 400

    image_file = request.files['image']
    message = request.form['message']

    if not message:
        return jsonify({'success': False, 'message': 'Message cannot be empty.'}), 400

    try:
        image_bytes = image_file.read()
        result_bytes = encode_message_from_bytes(image_bytes, message)

        return send_file(
            io.BytesIO(result_bytes),
            mimetype='image/png',
            as_attachment=True,
            download_name='hidden_message.png',
        )
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500


@main_bp.route('/api/steg/decode', methods=['POST'])
def api_steg_decode():
    if 'image' not in request.files:
        return jsonify({'success': False, 'message': 'Image is required.'}), 400

    image_file = request.files['image']
    try:
        image_bytes = image_file.read()
        message = decode_message_from_bytes(image_bytes)
        return jsonify({'success': True, 'message': message})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': f'Error: {str(e)}'}), 500
