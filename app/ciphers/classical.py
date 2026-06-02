import string


# ═══════════════════════════════════════════════════════════════════════════
# 1. ATBASH CIPHER
# ═══════════════════════════════════════════════════════════════════════════

def atbash_encrypt(plaintext: str) -> str:
    result = []
    for char in plaintext:
        if char.isalpha():
            # Get position (0-25)
            if char.isupper():
                # A=0, B=1, ... Z=25. Reverse: 25-pos
                pos = ord(char) - ord('A')
                new_pos = 25 - pos
                result.append(chr(new_pos + ord('A')))
            else:
                pos = ord(char) - ord('a')
                new_pos = 25 - pos
                result.append(chr(new_pos + ord('a')))
        else:
            # Non-letter characters pass through unchanged
            result.append(char)
    return ''.join(result)


def atbash_decrypt(ciphertext: str) -> str:
    return atbash_encrypt(ciphertext)


# ═══════════════════════════════════════════════════════════════════════════
# 2. MONOALPHABETIC CIPHER
# ═══════════════════════════════════════════════════════════════════════════

def _generate_mono_alphabet(key: str) -> str:
    key = key.upper()
    # Remove non-letters and duplicates while preserving order
    seen = set()
    unique_key = []
    for char in key:
        if char.isalpha() and char not in seen:
            seen.add(char)
            unique_key.append(char)

    # Append remaining alphabet letters
    for char in string.ascii_uppercase:
        if char not in seen:
            unique_key.append(char)

    return ''.join(unique_key)


def monoalphabetic_encrypt(plaintext: str, key: str) -> str:
    if not key or not key.strip():
        return plaintext

    sub_alphabet = _generate_mono_alphabet(key)

    result = []
    for char in plaintext:
        if char.isalpha():
            pos = ord(char.upper()) - ord('A')
            new_char = sub_alphabet[pos]
            # Preserve original case
            result.append(new_char if char.isupper() else new_char.lower())
        else:
            result.append(char)
    return ''.join(result)


def monoalphabetic_decrypt(ciphertext: str, key: str) -> str:
    if not key or not key.strip():
        return ciphertext

    sub_alphabet = _generate_mono_alphabet(key)

    # Build reverse mapping: sub_alphabet[i] → original alphabet[i]
    reverse_map = {}
    for i, char in enumerate(sub_alphabet):
        reverse_map[char] = chr(i + ord('A'))

    result = []
    for char in ciphertext:
        if char.isalpha():
            original = reverse_map[char.upper()]
            result.append(original if char.isupper() else original.lower())
        else:
            result.append(char)
    return ''.join(result)


def get_mono_alphabet(key: str) -> str:
    return _generate_mono_alphabet(key)


# ═══════════════════════════════════════════════════════════════════════════
# 3. MULTIPLICATIVE CIPHER
# ═══════════════════════════════════════════════════════════════════════════

def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _mod_inverse(a: int, m: int) -> int:
    if _gcd(a, m) != 1:
        raise ValueError(
            f"No modular inverse exists for {a} mod {m}. "
            f"Key must be coprime to 26 (valid keys: 1,3,5,7,9,11,15,17,19,21,23,25)."
        )
    # Extended Euclidean Algorithm
    g, x, _ = _extended_gcd(a, m)
    return x % m


def _extended_gcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def multiplicative_encrypt(plaintext: str, key: int) -> str:
    key = key % 26
    if _gcd(key, 26) != 1:
        raise ValueError(
            f"Key {key} is not coprime to 26. "
            f"Valid keys: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25."
        )

    result = []
    for char in plaintext:
        if char.isalpha():
            pos = ord(char.upper()) - ord('A')
            new_pos = (pos * key) % 26
            new_char = chr(new_pos + ord('A'))
            result.append(new_char if char.isupper() else new_char.lower())
        else:
            result.append(char)
    return ''.join(result)


def multiplicative_decrypt(ciphertext: str, key: int) -> str:
    key = key % 26
    inv = _mod_inverse(key, 26)

    result = []
    for char in ciphertext:
        if char.isalpha():
            pos = ord(char.upper()) - ord('A')
            new_pos = (pos * inv) % 26
            new_char = chr(new_pos + ord('A'))
            result.append(new_char if char.isupper() else new_char.lower())
        else:
            result.append(char)
    return ''.join(result)


# ═══════════════════════════════════════════════════════════════════════════
# 4. PLAYFAIR CIPHER
# ═══════════════════════════════════════════════════════════════════════════

def _build_playfair_matrix(key: str) -> list:
    key = key.upper().replace('J', 'I')
    seen = set()
    letters = []

    # Add unique key letters
    for char in key:
        if char.isalpha() and char not in seen:
            seen.add(char)
            letters.append(char)

    # Add remaining alphabet letters (I/J share a cell)
    for char in string.ascii_uppercase:
        if char == 'J':
            continue  # J is treated as I
        if char not in seen:
            seen.add(char)
            letters.append(char)

    # Build 5x5 matrix
    matrix = []
    for i in range(0, 25, 5):
        matrix.append(letters[i:i + 5])

    return matrix


def _find_position(matrix: list, char: str) -> tuple:
    char = char.upper()
    if char == 'J':
        char = 'I'  # J is treated as I
    for row in range(5):
        for col in range(5):
            if matrix[row][col] == char:
                return (row, col)
    return None


def get_playfair_matrix(key: str) -> list:
    return _build_playfair_matrix(key)


def _prepare_playfair_text(text: str) -> str:
    text = text.upper().replace('J', 'I')
    text = ''.join(c for c in text if c.isalpha())

    # Split into digraphs, inserting X for repeated letters
    prepared = []
    i = 0
    while i < len(text):
        if i + 1 < len(text):
            if text[i] == text[i + 1]:
                prepared.append(text[i])
                prepared.append('X')
                i += 1
            else:
                prepared.append(text[i])
                prepared.append(text[i + 1])
                i += 2
        else:
            prepared.append(text[i])
            prepared.append('X')  # Pad odd length
            i += 1

    return ''.join(prepared)


def playfair_encrypt(plaintext: str, key: str) -> str:
    if not key or not key.strip():
        return plaintext.upper()

    matrix = _build_playfair_matrix(key)
    prepared = _prepare_playfair_text(plaintext)

    result = []
    for i in range(0, len(prepared), 2):
        a, b = prepared[i], prepared[i + 1]
        row_a, col_a = _find_position(matrix, a)
        row_b, col_b = _find_position(matrix, b)

        if row_a == row_b:
            # SAME ROW: shift right
            result.append(matrix[row_a][(col_a + 1) % 5])
            result.append(matrix[row_b][(col_b + 1) % 5])
        elif col_a == col_b:
            # SAME COLUMN: shift down
            result.append(matrix[(row_a + 1) % 5][col_a])
            result.append(matrix[(row_b + 1) % 5][col_b])
        else:
            # RECTANGLE: swap columns
            result.append(matrix[row_a][col_b])
            result.append(matrix[row_b][col_a])

    return ''.join(result)


def playfair_decrypt(ciphertext: str, key: str) -> str:
    if not key or not key.strip():
        return ciphertext.upper()

    matrix = _build_playfair_matrix(key)
    # Clean input
    ciphertext = ciphertext.upper().replace('J', 'I')
    ciphertext = ''.join(c for c in ciphertext if c.isalpha())

    # Pad if odd
    if len(ciphertext) % 2 != 0:
        ciphertext += 'X'

    result = []
    for i in range(0, len(ciphertext), 2):
        a, b = ciphertext[i], ciphertext[i + 1]
        row_a, col_a = _find_position(matrix, a)
        row_b, col_b = _find_position(matrix, b)

        if row_a == row_b:
            # SAME ROW: shift LEFT (reverse of encryption)
            result.append(matrix[row_a][(col_a - 1) % 5])
            result.append(matrix[row_b][(col_b - 1) % 5])
        elif col_a == col_b:
            # SAME COLUMN: shift UP (reverse of encryption)
            result.append(matrix[(row_a - 1) % 5][col_a])
            result.append(matrix[(row_b - 1) % 5][col_b])
        else:
            # RECTANGLE: swap columns (same as encryption)
            result.append(matrix[row_a][col_b])
            result.append(matrix[row_b][col_a])

    return ''.join(result)
