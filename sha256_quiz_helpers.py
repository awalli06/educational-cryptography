"""COMPSCI 4CR3 — SHA-256 STUDY HELPERS

Designed to accompany the Hash Functions lecture's SHA-2 slides.
Edit the examples in RUN SELECTED EXAMPLES at the bottom. Uncomment just the
calls you want. Uses built-in Python only.

IMPORTANT LECTURE TYPO: The lecture's 'Ch' line appears to say
(x AND y) XOR (x AND NOT z). Standard SHA-256 uses
(x AND y) XOR ((NOT x) AND z), implemented below and required to get
correct SHA-256 digests. All other SHA-256 operations follow the slides.
"""

import hashlib  # Used ONLY to independently check the completed SHA-256 result.

MASK = 0xFFFFFFFF  # 32 ones in binary: restrict words to 32 bits.

# Standard SHA-256 initial state, eight 32-bit words (lecture's H_0).
INITIAL_HASH = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

# 64 SHA-256 round constants K[0] through K[63], in hexadecimal.
K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]


def add32(*values):
    """SHA addition = ordinary integer addition MODULO 2**32, NOT XOR."""
    return sum(values) & MASK


def rotr(x, amount):
    """Right ROTATE: bits falling off right reappear on the left."""
    amount %= 32
    x &= MASK
    return ((x >> amount) | (x << (32 - amount))) & MASK


def shr(x, amount):
    """Right SHIFT: discarded bits are lost, zeros enter on left."""
    return (x & MASK) >> amount


def ch(x, y, z):
    """Choose: where x bit is 1 choose y bit, else choose z bit."""
    return ((x & y) ^ ((~x) & z)) & MASK


def maj(x, y, z):
    """Majority: output the bit that at least two of x,y,z have."""
    return ((x & y) ^ (x & z) ^ (y & z)) & MASK


def big_sigma0(x):
    """Capital Sigma0, used on A in T2 (ROTATE 2,13,22)."""
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)


def big_sigma1(x):
    """Capital Sigma1, used on E in T1 (ROTATE 6,11,25)."""
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)


def small_sigma0(x):
    """Lowercase sigma0, used in expanding W (ROTATE 7,18; SHIFT 3)."""
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)


def small_sigma1(x):
    """Lowercase sigma1, used in expanding W (ROTATE 17,19; SHIFT 10)."""
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)


def message_bytes(message):
    """Accept UTF-8 text or raw bytes. ASCII 'abc' is 24 bits."""
    if isinstance(message, str):
        return message.encode('utf-8')
    if isinstance(message, bytes):
        return message
    raise TypeError('Message must be a str or bytes.')


def padding(message, verbose=True):
    """Pad a message and return bytes whose length is a multiple of 64.

    If original message has L bits, append one '1' bit, then k zero bits
    so L+1+k = 448 (mod 512), then append L as a 64-bit big-endian value.
    Since our input is BYTES, appending byte 0x80 adds the one bit + 7 zeros.
    Standard SHA-256 supports message lengths less than 2**64 bits.
    """
    data = message_bytes(message)
    bit_length = len(data) * 8
    if bit_length >= 2**64:
        raise ValueError('SHA-256 message must be shorter than 2**64 bits.')
    zero_bytes = (56 - (len(data) + 1) % 64) % 64
    zero_bits = (448 - (bit_length + 1)) % 512
    padded = data + b'\x80' + b'\x00' * zero_bytes + bit_length.to_bytes(8, 'big')
    if verbose:
        print('ORIGINAL:', repr(data), '| bits L =', bit_length)
        print('k zero bits =', zero_bits, '| total padded bits =', len(padded)*8)
        print('Number of 512-bit blocks =', len(padded)//64)
        print('Padded bytes (hex) =', padded.hex())
        print('64-bit length field =', padded[-8:].hex())
    return padded


def expand_words(block, verbose=True):
    """Expand ONE 512-bit (64-byte) block to W0...W63.

    W0..W15: 16 original 32-bit words, BIG-ENDIAN.
    Wj (j >= 16) = sigma1(W[j-2]) + W[j-7] + sigma0(W[j-15])
                   + W[j-16] (mod 2**32).
    """
    if not isinstance(block, bytes) or len(block) != 64:
        raise ValueError('Supply exactly one 64-byte/512-bit block (bytes).')
    w = [int.from_bytes(block[i:i+4], 'big') for i in range(0, 64, 4)]
    for j in range(16, 64):
        w.append(add32(small_sigma1(w[j-2]), w[j-7],
                       small_sigma0(w[j-15]), w[j-16]))
    if verbose:
        for j, word in enumerate(w):
            print(f'W{j:02d} = 0x{word:08x}  ({word:032b})')
    return w


def calculate_t1_t2(a, b, c, d, e, f, g, h, wj, kj, verbose=True):
    """Calculate T1 and T2 for ONE round using current A..H, Wj, Kj.

    T1 = H + Sigma1(E) + Ch(E,F,G) + Kj + Wj (mod 2**32)
    T2 = Sigma0(A) + Maj(A,B,C) (mod 2**32)
    These additions are NOT XORs. In the first round, supply W0 and K0.
    """
    s1, choice = big_sigma1(e), ch(e, f, g)
    s0, majority = big_sigma0(a), maj(a, b, c)
    t1 = add32(h, s1, choice, kj, wj)
    t2 = add32(s0, majority)
    if verbose:
        print(f'Sigma1(E)={s1:08x}, Ch(E,F,G)={choice:08x}')
        print(f'Sigma0(A)={s0:08x}, Maj(A,B,C)={majority:08x}')
        print(f'Kj={kj:08x}, Wj={wj:08x}')
        print(f'T1={t1:08x}; T2={t2:08x}')
    return t1, t2


def reassign_abcdefgh(a, b, c, d, e, f, g, h, t1, t2, verbose=True):
    """Perform ONE parallel SHA-256 round reassignment.

    New A = T1+T2; B=old A; C=old B; D=old C;
    E = old D+T1; F=old E; G=old F; H=old G (32-bit sums).
    ALL right sides use the ORIGINAL eight variables simultaneously.
    """
    updated = (add32(t1, t2), a, b, c, add32(d, t1), e, f, g)
    if verbose:
        for name, value in zip('ABCDEFGH', updated):
            print(f'{name} = 0x{value:08x}')
    return updated


def sha_round(state, wj, kj, verbose=True):
    """One full compression round: T1/T2 calculation AND reassignment."""
    t1, t2 = calculate_t1_t2(*state, wj, kj, verbose=verbose)
    return reassign_abcdefgh(*state, t1, t2, verbose=verbose)


def sha256(message, verbose=False):
    """Compute a complete SHA-256 digest (all blocks, all 64 rounds).

    Initialize H0. For EACH 512-bit block:
      1. Copy the previous H state into working variables A..H.
      2. Expand 16 message words into 64 schedule words.
      3. Run 64 rounds; every round updates A..H.
      4. ONLY AFTER ALL 64 ROUNDS, add working A..H to the previous
         H state, component by component mod 2**32 (feed-forward).
    Join the 8 final state words into a 256-bit/64-hex-character digest.
    """
    padded = padding(message, verbose=False)
    h_state = INITIAL_HASH.copy()
    for block_index in range(0, len(padded), 64):
        block = padded[block_index:block_index + 64]
        w = expand_words(block, verbose=False)
        state = tuple(h_state)
        if verbose:
            print(f'\nBLOCK {block_index//64 + 1}: start A..H =',
                  ' '.join(f'{value:08x}' for value in state))
        for j in range(64):
            if verbose:
                print(f'ROUND {j}:')
            state = sha_round(state, w[j], K[j], verbose=verbose)
        # Componentwise additions happen after 64 rounds, not every round.
        h_state = [add32(old, new) for old, new in zip(h_state, state)]
        if verbose:
            print('H after this block:', ' '.join(f'{v:08x}' for v in h_state))
    digest = ''.join(f'{value:08x}' for value in h_state)
    print('SHA-256:', digest)
    return digest


def verify_sha256(message):
    """Compare our code against Python's tested standard-library SHA-256."""
    calculated = sha256(message)
    expected = hashlib.sha256(message_bytes(message)).hexdigest()
    print('hashlib :', expected)
    print('MATCH?  :', calculated == expected)
    return calculated == expected


# ========================================================================
# RUN SELECTED EXAMPLES — CHANGE NUMBERS/TEXT HERE AND UNCOMMENT THE LINES
# ========================================================================
if __name__ == '__main__':
    message = 'abc'  # Change to any text, e.g. 'Hello' or 'COMPSCI 4CR3'.

    # 1. Padding: see L, k, complete padded block in hex, number of blocks.
    # padded = padding(message)

    # 2. Word expansion: show W0 through W63 for the first padded block.
    # padded = padding(message, verbose=False)
    # words = expand_words(padded[:64])

    # 3. T1 and T2 for ROUND ZERO (W0) of the first block.
    # Change these values for any later round or a question supplying A..H.
    # padded = padding(message, verbose=False)
    # words = expand_words(padded[:64], verbose=False)
    # A, B, C, D, E, F, G, H = INITIAL_HASH
    # W0 = words[0]       # Or enter your own value, e.g. W0 = 0x61626380
    # K0 = K[0]          # Or enter your own round constant.
    # T1, T2 = calculate_t1_t2(A, B, C, D, E, F, G, H, W0, K0)

    # 4. Reassign A..H using T1 and T2 you computed above (or set manually).
    # A, B, C, D, E, F, G, H = INITIAL_HASH
    # T1 = 0x00000001  # Replace with given T1 or uncomment step 3 to compute.
    # T2 = 0x00000002  # Replace with given T2 or uncomment step 3 to compute.
    # updated = reassign_abcdefgh(A, B, C, D, E, F, G, H, T1, T2)

    # 5. Complete a single round zero on the first padded message block.
    # padded = padding(message, verbose=False)
    # words = expand_words(padded[:64], verbose=False)
    # updated = sha_round(INITIAL_HASH, words[0], K[0])

    # 6. FULL SHA-256, with minimal output (digest only):
    # sha256(message)

    # 7. FULL SHA-256, printing EVERY round and updated state (very long):
    # sha256(message, verbose=True)

    # 8. Verify with Python's hashlib (this is enabled by default):
    verify_sha256(message)
