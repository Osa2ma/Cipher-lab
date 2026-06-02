import hashlib
import os
import hmac


def hash_md5(text: str) -> str:
    return hashlib.md5(text.encode('utf-8')).hexdigest()


def hash_sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def hash_with_salt(text: str, salt: bytes = None) -> str:
    if salt is None:
        # Generate 16 random bytes using the OS's CSPRNG
        salt = os.urandom(16)

    # Combine salt + password, then hash
    salted = salt + text.encode('utf-8')
    hash_hex = hashlib.sha256(salted).hexdigest()


    return salt.hex() + ':' + hash_hex


def verify_salted_hash(text: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split(':')
        if len(parts) != 2:
            return False

        salt = bytes.fromhex(parts[0])
        stored_digest = parts[1]

        # Re-hash with the same salt
        computed = hashlib.sha256(salt + text.encode('utf-8')).hexdigest()

        # SECURITY: Constant-time comparison prevents timing attacks
        return hmac.compare_digest(computed, stored_digest)
    except (ValueError, IndexError):
        return False
