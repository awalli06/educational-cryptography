"""COMPSCI 4CR3 — public-key cryptography / RSA quiz helpers.

Educational code for small integers used in quiz exercises.
NOT a secure implementation for real-world cryptography (no padding,
secure prime generation, or side-channel protections).

Edit the variables in the RUN EXAMPLES section at the bottom and
uncomment the calls you want to run.
"""


def euclidean_algorithm(r0, r1):
    """Return gcd(r0, r1) using repeated division with remainder."""
    if not isinstance(r0, int) or not isinstance(r1, int):
        raise TypeError("r0 and r1 must be integers")
    a, b = abs(r0), abs(r1)
    print(f"Euclidean algorithm: gcd({r0}, {r1})")
    while b != 0:
        quotient, remainder = divmod(a, b)  # a = quotient*b + remainder
        print(f"  {a} = {quotient}({b}) + {remainder}")
        a, b = b, remainder  # Reduce to a smaller equivalent GCD problem
    print(f"  gcd = {a}\n")
    return a


def extended_euclidean_algorithm(r0, r1):
    """Return (gcd, s, t) with s*r0 + t*r1 = gcd(r0, r1).

    's' is the coefficient of r0; 't' is the coefficient of r1.
    To find e^(-1) mod phi, CALL THIS AS (e, phi): when gcd=1,
    the coefficient s, reduced modulo phi, is the inverse d.
    """
    if not isinstance(r0, int) or not isinstance(r1, int):
        raise TypeError("r0 and r1 must be integers")
    old_r, r = r0, r1
    old_s, s = 1, 0  # Coefficients of original r0
    old_t, t = 0, 1  # Coefficients of original r1
    print(f"Extended Euclidean algorithm for {r0} and {r1}:")
    while r != 0:
        quotient = old_r // r
        print(f"  {old_r} = {quotient}({r}) + {old_r - quotient*r}")
        old_r, r = r, old_r - quotient*r
        old_s, s = s, old_s - quotient*s
        old_t, t = t, old_t - quotient*t
    gcd, coef_r0, coef_r1 = abs(old_r), old_s, old_t
    if old_r < 0:
        coef_r0, coef_r1 = -coef_r0, -coef_r1
    print(f"  {gcd} = ({coef_r0})({r0}) + ({coef_r1})({r1})")
    print(f"  gcd = {gcd}, s = {coef_r0}, t = {coef_r1}\n")
    return gcd, coef_r0, coef_r1


def euler_phi(n):
    """Return phi(n): number of integers 1..n coprime to n.

    Uses the prime-factor formula: phi(n) = n*PRODUCT(1 - 1/p)
    over each DISTINCT prime factor p. Works for any positive integer n.
    In RSA, when p and q are distinct primes, phi(p*q)=(p-1)*(q-1).
    """
    if not isinstance(n, int) or n < 1:
        raise ValueError("n must be a positive integer")
    result, remaining = n, n
    prime_factors = []
    factor = 2
    while factor * factor <= remaining:
        if remaining % factor == 0:
            prime_factors.append(factor)
            result -= result // factor  # Multiply by (1 - 1/factor)
            while remaining % factor == 0:
                remaining //= factor  # Use each distinct prime only once
        factor += 1 if factor == 2 else 2  # After 2, test odd candidates
    if remaining > 1:
        prime_factors.append(remaining)
        result -= result // remaining
    print(f"Euler phi: phi({n}) = {result}")
    print(f"  Distinct prime factors: {prime_factors}\n")
    return result


def is_prime(n):
    """Simple primality test adequate for small quiz numbers."""
    if not isinstance(n, int) or n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    divisor = 3
    while divisor * divisor <= n:
        if n % divisor == 0:
            return False
        divisor += 2
    return True


def rsa_key_generation(p, q, e=None):
    """Create toy RSA keys from primes p, q and optional exponent e.

    Returns (public_key, private_key), where:
        public_key = (n, e)
        private_key = (n, d)  # n is also needed for decryption

    If e is omitted, choose a small valid exponent automatically.
    If e is supplied, verify gcd(e, phi(n)) = 1.
    """
    if not is_prime(p) or not is_prime(q):
        raise ValueError("Both p and q must be prime integers")
    if p == q:
        raise ValueError("p and q must be distinct primes")
    n = p * q
    phi = (p - 1) * (q - 1)
    if phi <= 2:
        raise ValueError("Choose larger primes for this exercise")

    if e is None:
        # Typical public exponent in real RSA is 65537, but it may be too
        # large for small classroom examples, so fall back to smaller ones.
        for candidate in (65537, 17, 5, 3):
            if 1 < candidate < phi and _gcd(candidate, phi) == 1:
                e = candidate
                break
        if e is None:
            e = next(candidate for candidate in range(2, phi)
                     if _gcd(candidate, phi) == 1)
    elif not isinstance(e, int) or not (1 < e < phi) or _gcd(e, phi) != 1:
        raise ValueError("e must satisfy 1 < e < phi(n) and gcd(e, phi(n)) = 1")

    print("RSA key generation")
    print(f"  p = {p}, q = {q}")
    print(f"  n = p*q = {p}*{q} = {n}")
    print(f"  phi(n) = (p-1)(q-1) = ({p-1})({q-1}) = {phi}")
    print(f"  e = {e}, gcd(e, phi(n)) = {_gcd(e, phi)}")
    gcd, s, t = extended_euclidean_algorithm(e, phi)
    d = s % phi  # Take positive representative of inverse
    assert gcd == 1 and (e * d) % phi == 1
    print(f"  Extended Euclid: 1 = ({s})*{e} + ({t})*{phi}")
    print(f"  d = {s} mod {phi} = {d}")
    print(f"  Check: ({e}*{d}) mod {phi} = {(e*d) % phi}")
    print(f"  PUBLIC KEY  (n, e) = ({n}, {e})")
    print(f"  PRIVATE KEY (n, d) = ({n}, {d})\n")
    return (n, e), (n, d)


def _gcd(a, b):
    """Silent GCD used internally, so key generation doesn't print extra steps."""
    while b:
        a, b = b, a % b
    return abs(a)


def rsa_encrypt(message, public_key):
    """Optional toy textbook-RSA encryption for integer 0 <= message < n."""
    n, e = public_key
    if not isinstance(message, int) or not 0 <= message < n:
        raise ValueError("Message must be an integer between 0 and n-1")
    ciphertext = pow(message, e, n)  # Efficiently compute message**e % n
    print(f"Encrypt: {message}^{e} mod {n} = {ciphertext}")
    return ciphertext


def rsa_decrypt(ciphertext, private_key):
    """Optional toy textbook-RSA decryption for integer 0 <= ciphertext < n."""
    n, d = private_key
    if not isinstance(ciphertext, int) or not 0 <= ciphertext < n:
        raise ValueError("Ciphertext must be an integer between 0 and n-1")
    message = pow(ciphertext, d, n)
    print(f"Decrypt: {ciphertext}^{d} mod {n} = {message}")
    return message


# ===============================================================
# RUN EXAMPLES — EDIT THE NUMBERS AND UNCOMMENT WHAT YOU WANT
# ===============================================================
if __name__ == "__main__":
    print(rsa_encrypt(1947213863, (5150537947, 65537)))
    # 1) EUCLIDEAN ALGORITHM
    #r0 = 40
    #r1 = 7
    #euclidean_algorithm(r0, r1)

    # 2) EXTENDED EUCLIDEAN ALGORITHM
    # To find inverse of e mod phi, set r0=e and r1=phi.
    #r0 = 7
    #r1 = 40
    #extended_euclidean_algorithm(r0, r1)

    # 3) EULER PHI FUNCTION
    #n = 18446743979220271189
    #euler_phi(n)
