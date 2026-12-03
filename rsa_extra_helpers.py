"""COMPSCI 4CR3 — extra RSA study helpers.

Matches the style of rsa_encrypt(message, public_key) and
rsa_decrypt(ciphertext, private_key), where keys are (n, e) and (n, d).

The OAEP function below reproduces the simplified H1/H2 layout in the
course slides. It is NOT the standardized RSAES-OAEP format; do not use
this educational implementation for real communications.
"""

import hashlib
import secrets


# ------------------------------------------------------------
# 1. SQUARE-AND-MULTIPLY (RSA slides 12–13)
# ------------------------------------------------------------
def square_and_multiply(x, exponent, n):
    """Calculate x^exponent mod n, using repeated squaring."""
    if n <= 0 or exponent < 0:
        raise ValueError("n must be positive and exponent must be nonnegative")

    y = x % n  # current power: x^(1), x^(2), x^(4), ...
    z = 1 % n  # accumulates the answer
    binary_exponent = bin(exponent)[2:]

    # Process binary digits from right to left (least significant first).
    for bit in reversed(binary_exponent):
        if bit == "1":
            z = (z * y) % n
        y = (y * y) % n

    print(f"{x}^{exponent} mod {n} = {z}")
    return z


# ------------------------------------------------------------
# 2. MILLER–RABIN (RSA slides 16–17)
# ------------------------------------------------------------
def miller_rabin(p, trials=30):
    """Return True if p passes all Miller–Rabin trials; False if composite."""
    if trials < 1:
        raise ValueError("trials must be at least 1")
    if p < 2:
        return False
    if p in (2, 3):
        return True
    if p % 2 == 0:
        return False

    # Write p - 1 = 2^u * r, where r is odd.
    r = p - 1
    u = 0
    while r % 2 == 0:
        r //= 2
        u += 1

    for _ in range(trials):
        # Choose a random base a in [2, p-2].
        a = secrets.randbelow(p - 3) + 2
        z = pow(a, r, p)

        # Both +1 and -1 are acceptable starting values.
        if z == 1 or z == p - 1:
            continue

        # Repeatedly square z. We must encounter -1 to pass.
        for _ in range(u - 1):
            z = (z * z) % p
            if z == p - 1:
                break
        else:
            return False  # This base proves p is composite.

    return True  # Probably prime, not a mathematical guarantee.


# ------------------------------------------------------------
# 3. TEXTBOOK RSA MALLEABILITY (RSA slide 19)
# ------------------------------------------------------------
def rsa_malleability_attack(ciphertext, public_key, t):
    """Turn encryption of x into encryption of t*x mod n.

    This ONLY demonstrates why textbook (unpadded) RSA is malleable.
    The attacker needs the public key, not the private key.
    """
    n, e = public_key
    if not (0 <= ciphertext < n):
        raise ValueError("ciphertext must be in the range 0 to n-1")

    modified_ciphertext = (pow(t, e, n) * ciphertext) % n
    print(f"Original ciphertext: {ciphertext}")
    print(f"Modified ciphertext: {modified_ciphertext}")
    print(f"After decryption: (t * original_message) mod {n}")
    return modified_ciphertext


def rsa_malleability_demo(message, public_key, private_key, t):
    """Demonstrate the attack using existing rsa_encrypt/rsa_decrypt."""
    # Import or define rsa_encrypt/rsa_decrypt in your original RSA file.
    ciphertext = rsa_encrypt(message, public_key)
    changed = rsa_malleability_attack(ciphertext, public_key, t)
    recovered = rsa_decrypt(changed, private_key)
    expected = (t * message) % public_key[0]
    print(f"Decrypted modified message: {recovered}")
    print(f"Expected t * message mod n: {expected}")
    return recovered


# ------------------------------------------------------------
# 4. SIMPLIFIED SLIDE OAEP (RSA slide 20)
# ------------------------------------------------------------
def hash_expand(data, length):
    """Expand SHA-256 output to any requested byte length.

    Used as the slide's H1 and H2 masking functions. This is an
    educational counter-based hash expansion, not standardized OAEP MGF1.
    """
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(data + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def xor_bytes(a, b):
    """XOR two same-length byte strings."""
    if len(a) != len(b):
        raise ValueError("Both inputs must have the same length")
    return bytes(x ^ y for x, y in zip(a, b))


def rsa_oaep_encrypt(message, public_key, seed_bytes=16, zero_bytes=8):
    """Encrypt bytes using the exact simplified slide structure.

    x   = (message || zeros) XOR H1(rand)
    pad = rand XOR H2(x)
    ciphertext = RSA((x || pad))

    Use a sufficiently large RSA modulus. Returns an integer ciphertext.
    """
    n, e = public_key
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes, for example b'hello'")
    if seed_bytes < 1 or zero_bytes < 1:
        raise ValueError("seed_bytes and zero_bytes must be positive")
    modulus_bytes = (n.bit_length() + 7) // 8

    # One spare leading byte guarantees that the encoded number is < n.
    max_message_bytes = modulus_bytes - seed_bytes - zero_bytes - 1 - 4
    if max_message_bytes < 0 or len(message) > max_message_bytes:
        raise ValueError("RSA modulus too small for this message and padding")

    # Fix the message field's width to enable unambiguous decoding.
    message_field_bytes = modulus_bytes - seed_bytes - 1 - zero_bytes
    # Record the original message length explicitly (4 bytes).
    # This requires enough room for the header inside the message field.
    if message_field_bytes < 4 or len(message) > message_field_bytes - 4:
        raise ValueError("RSA modulus too small to include message length")
    fixed_message = len(message).to_bytes(4, "big") + message
    fixed_message = fixed_message.ljust(message_field_bytes, b"\x00")

    rand = secrets.token_bytes(seed_bytes)
    padded_message = fixed_message + b"\x00" * zero_bytes
    x = xor_bytes(padded_message, hash_expand(rand, len(padded_message)))
    pad = xor_bytes(rand, hash_expand(x, seed_bytes))
    encoded_bytes = b"\x00" + x + pad
    encoded_number = int.from_bytes(encoded_bytes, "big")

    ciphertext = pow(encoded_number, e, n)
    print(f"OAEP ciphertext: {ciphertext}")
    return ciphertext


def rsa_oaep_decrypt(ciphertext, private_key, seed_bytes=16, zero_bytes=8):
    """Reverse the simplified slide OAEP operations and check zero padding."""
    n, d = private_key
    modulus_bytes = (n.bit_length() + 7) // 8
    if not (0 <= ciphertext < n):
        raise ValueError("ciphertext must be between 0 and n-1")
    if modulus_bytes <= seed_bytes + zero_bytes + 5:
        raise ValueError("RSA modulus too small")

    encoded_number = pow(ciphertext, d, n)
    encoded_bytes = encoded_number.to_bytes(modulus_bytes, "big")
    if encoded_bytes[0] != 0:
        raise ValueError("Invalid OAEP leading byte")

    x = encoded_bytes[1:-seed_bytes]
    pad = encoded_bytes[-seed_bytes:]
    rand = xor_bytes(pad, hash_expand(x, seed_bytes))
    padded_message = xor_bytes(x, hash_expand(rand, len(x)))
    if padded_message[-zero_bytes:] != b"\x00" * zero_bytes:
        raise ValueError("Invalid OAEP zero padding")

    message_field = padded_message[:-zero_bytes]
    message_length = int.from_bytes(message_field[:4], "big")
    if message_length > len(message_field) - 4:
        raise ValueError("Invalid OAEP message length")
    if any(message_field[4 + message_length:]):
        raise ValueError("Invalid OAEP message padding")
    message = message_field[4:4 + message_length]
    print(f"Recovered OAEP message: {message}")
    return message


# ------------------------------------------------------------
# RUN EXAMPLES — uncomment only the examples you want to run.
# ------------------------------------------------------------
if __name__ == "__main__":
    # Example 1: Square-and-multiply
    square_and_multiply(5, 6, 9)

    # Example 2: Miller–Rabin
    print("13 likely prime:", miller_rabin(13, trials=30))
    print("21 likely prime:", miller_rabin(21, trials=30))

    # Example 3: Malleability. Small RSA key for a classroom example.
    # Paste your existing rsa_encrypt and rsa_decrypt functions above,
    # or import them from your current RSA file.
    # public_key = (85, 9)
    # private_key = (85, 57)
    # rsa_malleability_demo(23, public_key, private_key, t=2)

    # Example 4: OAEP. A tiny classroom RSA key like n=85 is TOO SMALL.
    # Generate a real-size RSA key, such as 1024+ bits, using your
    # existing key-generation code, and use it ONLY for learning.
    # cipher = rsa_oaep_encrypt(b"hello", public_key)
    # plaintext = rsa_oaep_decrypt(cipher, private_key)
