import os
import hashlib

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad


# ═══════════════════════════════════════════════════════════════════════════
# KEY DERIVATION
# ═══════════════════════════════════════════════════════════════════════════

def derive_aes_key(master_password: str) -> bytes:
    return hashlib.sha256(master_password.encode('utf-8')).digest()


def derive_des_key(password: str) -> bytes:
    return hashlib.sha256(password.encode('utf-8')).digest()[:8]


# ═══════════════════════════════════════════════════════════════════════════
# AES ENCRYPTION / DECRYPTION
# ═══════════════════════════════════════════════════════════════════════════

def aes_encrypt(plaintext: str, key: bytes) -> bytes:
    iv = os.urandom(16)  # AES block size = 16 bytes

    # Step 2: Create AES cipher in CBC mode
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Step 3: Pad plaintext to block size and encrypt
    # PKCS7 padding: if 3 bytes short, add b'\x03\x03\x03'
    padded_data = pad(plaintext.encode('utf-8'), AES.block_size)
    ciphertext = cipher.encrypt(padded_data)

    # Step 4: Prepend IV to ciphertext for storage
    return iv + ciphertext


def aes_decrypt(data: bytes, key: bytes) -> str:
    # Step 1: Split IV and ciphertext
    iv = data[:16]
    ciphertext = data[16:]

    # Step 2: Create AES cipher with the same key and IV
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Step 3: Decrypt and remove padding
    padded_plaintext = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_plaintext, AES.block_size)

    return plaintext.decode('utf-8')


# ═══════════════════════════════════════════════════════════════════════════
# DES ENCRYPTION / DECRYPTION (EDUCATIONAL DEMO ONLY)
# ═══════════════════════════════════════════════════════════════════════════

def des_encrypt(plaintext: str, key: bytes) -> bytes:
    iv = os.urandom(8)  # DES block size = 8 bytes
    cipher = DES.new(key, DES.MODE_CBC, iv)
    padded_data = pad(plaintext.encode('utf-8'), DES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    return iv + ciphertext


def des_decrypt(data: bytes, key: bytes) -> str:
    iv = data[:8]
    ciphertext = data[8:]
    cipher = DES.new(key, DES.MODE_CBC, iv)
    padded_plaintext = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_plaintext, DES.block_size)
    return plaintext.decode('utf-8')
