import math
import re
import secrets
import string


# ── Common passwords (top 100) ──────────────────────────────────

COMMON_PASSWORDS = frozenset({
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
    "master", "sunshine", "ashley", "bailey", "shadow", "123123",
    "654321", "superman", "qazwsx", "michael", "football", "password1",
    "password123", "batman", "login", "hello", "charlie", "donald",
    "admin", "welcome", "666666", "654321", "123456789", "0987654321",
    "1q2w3e4r", "qwerty123", "1qaz2wsx", "1234", "12345", "1111",
    "555555", "lovely", "7777777", "888888", "princess", "dragon",
    "whatever", "nicole", "daniel", "jessica", "rockyou", "robert",
    "joshua", "access", "money", "freedom", "computer", "mustang",
    "starwars", "silver", "dallas", "yankees", "hello", "amanda",
    "thomas", "soccer", "buster", "hunter", "andrew", "tiger",
    "orange", "junior", "pepper", "ginger", "ranger", "abcdef",
    "jennifer", "secret", "asdfgh", "matrix", "george", "jordan",
    "killer", "thunder", "fuck", "austin", "summer", "soccer",
    "harley", "hammer", "corvette", "merlin", "ferrari", "cheese",
    "pass", "test", "changeme", "p@ssword", "passw0rd",
    "zxcvbn", "1q2w3e", "qweasd", "internet", "cookie",
})


def assess(password: str) -> dict:
    if not password:
        return {
            'score': 0,
            'label': 'Very Weak',
            'entropy': 0.0,
            'suggestions': ['Enter a password.'],
            'criteria': _empty_criteria(),
        }

    score = 0
    suggestions = []
    length = len(password)

    # ── Character class detection ────────────────────────────
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))

    # ── Length scoring (0-35) ────────────────────────────────
    if length >= 16:
        score += 35
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    else:
        suggestions.append("Use at least 8 characters (12+ recommended).")

    # ── Character variety (0-20) ─────────────────────────────
    if has_lower:
        score += 5
    else:
        suggestions.append("Add lowercase letters (a–z).")
    if has_upper:
        score += 5
    else:
        suggestions.append("Add uppercase letters (A–Z).")
    if has_digit:
        score += 5
    else:
        suggestions.append("Add digits (0–9).")
    if has_symbol:
        score += 5
    else:
        suggestions.append("Add symbols (!@#$%^&*).")

    # ── Entropy bonus (0-15) ─────────────────────────────────
    entropy = _calc_entropy(password)
    entropy_bonus = min(15, int(entropy / 4))
    score += entropy_bonus

    # ── Penalties ────────────────────────────────────────────
    is_common = password.lower() in COMMON_PASSWORDS
    has_sequential = _has_sequential(password)
    has_repeated = _has_repeated(password)

    if is_common:
        score -= 30
        suggestions.append("This is a commonly used password.")
    if has_sequential:
        score -= 10
        suggestions.append("Avoid sequential characters (abc, 123).")
    if has_repeated:
        score -= 10
        suggestions.append("Avoid repeated characters (aaa, 111).")

    score = max(0, min(100, score))

    # ── Label ────────────────────────────────────────────────
    if score >= 80:
        label = 'Very Strong'
    elif score >= 60:
        label = 'Strong'
    elif score >= 40:
        label = 'Fair'
    elif score >= 20:
        label = 'Weak'
    else:
        label = 'Very Weak'

    return {
        'score': score,
        'label': label,
        'entropy': round(entropy, 1),
        'suggestions': suggestions,
        'criteria': {
            'length_ok': length >= 12,
            'has_lowercase': has_lower,
            'has_uppercase': has_upper,
            'has_digits': has_digit,
            'has_symbols': has_symbol,
            'no_common': not is_common,
            'no_sequential': not has_sequential,
            'no_repeated': not has_repeated,
        },
    }


def _calc_entropy(password: str) -> float:
    if not password:
        return 0.0
    charset = 0
    if any(c in string.ascii_lowercase for c in password):
        charset += 26
    if any(c in string.ascii_uppercase for c in password):
        charset += 26
    if any(c in string.digits for c in password):
        charset += 10
    if any(c in string.punctuation for c in password):
        charset += 32
    if charset == 0:
        charset = 128
    return math.log2(charset) * len(password)


def _has_sequential(password: str, min_run: int = 3) -> bool:
    if len(password) < min_run:
        return False
    run_up = run_down = 1
    for i in range(1, len(password)):
        diff = ord(password[i]) - ord(password[i - 1])
        if diff == 1:
            run_up += 1
            run_down = 1
        elif diff == -1:
            run_down += 1
            run_up = 1
        else:
            run_up = run_down = 1
        if run_up >= min_run or run_down >= min_run:
            return True
    return False


def _has_repeated(password: str, min_run: int = 3) -> bool:
    if len(password) < min_run:
        return False
    run = 1
    for i in range(1, len(password)):
        if password[i] == password[i - 1]:
            run += 1
            if run >= min_run:
                return True
        else:
            run = 1
    return False


def _empty_criteria() -> dict:
    return {
        'length_ok': False, 'has_lowercase': False, 'has_uppercase': False,
        'has_digits': False, 'has_symbols': False, 'no_common': True,
        'no_sequential': True, 'no_repeated': True,
    }


# ── Password Generator ──────────────────────────────────────────

def generate_password(length: int = 20, lowercase: bool = True,
                      uppercase: bool = True, digits: bool = True,
                      symbols: bool = True) -> str:
    length = max(8, min(128, length))
    pool = ''
    required = []

    if lowercase:
        pool += string.ascii_lowercase
        required.append(secrets.choice(string.ascii_lowercase))
    if uppercase:
        pool += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if digits:
        pool += string.digits
        required.append(secrets.choice(string.digits))
    if symbols:
        pool += "!@#$%^&*()-_=+[]{}|;:',.<>?/"
        required.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:',.<>?/"))

    if not pool:
        raise ValueError("At least one character class must be enabled.")

    # Fill remaining length
    remaining = length - len(required)
    filler = [secrets.choice(pool) for _ in range(remaining)]

    # Combine and shuffle securely
    chars = required + filler
    secrets.SystemRandom().shuffle(chars)

    return ''.join(chars)
