"""Educational AES toolkit (AES-128/192/256), pure Python, no dependencies.

States are 16 bytes in AES column-major order. All functions return bytes
unless indicated otherwise. Hex strings are accepted by the convenience
helper hex_bytes(). This is study code, NOT hardened for production use.
"""

from __future__ import annotations


def hex_bytes(value: str) -> bytes:
    """Parse hex, allowing '0x', whitespace, and spaces between bytes."""
    cleaned = value.replace('0x', '').replace('0X', '').replace(' ', '').replace('\n', '').replace(':', '')
    return bytes.fromhex(cleaned)


def to_hex(data: bytes | bytearray) -> str:
    return bytes(data).hex().upper()


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError('XOR operands must have the same length')
    return bytes(x ^ y for x, y in zip(a, b))


def gf_mul(a: int, b: int) -> int:
    """Multiply AES field elements in GF(2^8) using reduction by 0x11B."""
    if not (0 <= a <= 255 and 0 <= b <= 255):
        raise ValueError('AES field elements must be bytes (0..255)')
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= 0x1B
        b >>= 1
    return result


def xtime(a: int) -> int:
    return gf_mul(a, 2)


def gf_pow(a: int, n: int) -> int:
    result = 1
    while n:
        if n & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        n >>= 1
    return result


def rotl8(value: int, bits: int) -> int:
    bits %= 8
    return ((value << bits) | (value >> (8 - bits))) & 0xFF if bits else value


def sbox_byte(value: int) -> int:
    """AES S-box generated mathematically: GF inverse then affine transform."""
    if not 0 <= value <= 255:
        raise ValueError('Value must be a byte')
    v = gf_pow(value, 254) if value else 0
    return v ^ rotl8(v, 1) ^ rotl8(v, 2) ^ rotl8(v, 3) ^ rotl8(v, 4) ^ 0x63


SBOX = tuple(sbox_byte(i) for i in range(256))
_inv = [0] * 256
for _i, _out in enumerate(SBOX):
    _inv[_out] = _i
INV_SBOX = tuple(_inv)


def inverse_sbox_byte(value: int) -> int:
    return INV_SBOX[value]


def _check_state(state: bytes) -> None:
    if len(state) != 16:
        raise ValueError('AES state must contain exactly 16 bytes')


def state_matrix(state: bytes) -> list[list[int]]:
    """Print-friendly state: four rows, four columns, stored column-major."""
    _check_state(state)
    return [[state[4 * c + r] for c in range(4)] for r in range(4)]


def format_state(state: bytes) -> str:
    return '\n'.join(' '.join(f'{x:02X}' for x in row) for row in state_matrix(state))


def sub_bytes(state: bytes) -> bytes:
    _check_state(state)
    return bytes(SBOX[v] for v in state)


def inv_sub_bytes(state: bytes) -> bytes:
    _check_state(state)
    return bytes(INV_SBOX[v] for v in state)


def shift_rows(state: bytes) -> bytes:
    _check_state(state)
    return bytes(state[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4))


def inv_shift_rows(state: bytes) -> bytes:
    _check_state(state)
    return bytes(state[4 * ((c - r) % 4) + r] for c in range(4) for r in range(4))


MIX = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
INV_MIX = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))


def mix_column(column: bytes | list[int]) -> bytes:
    if len(column) != 4:
        raise ValueError('A column must contain 4 bytes')
    return bytes(_row_dot(row, column) for row in MIX)


def inv_mix_column(column: bytes | list[int]) -> bytes:
    if len(column) != 4:
        raise ValueError('A column must contain 4 bytes')
    return bytes(_row_dot(row, column) for row in INV_MIX)


def _row_dot(row: tuple[int, ...], col: bytes | list[int]) -> int:
    result = 0
    for coefficient, value in zip(row, col):
        result ^= gf_mul(coefficient, value)
    return result


def mix_columns(state: bytes) -> bytes:
    _check_state(state)
    return b''.join(mix_column(state[4*c:4*c+4]) for c in range(4))


def inv_mix_columns(state: bytes) -> bytes:
    _check_state(state)
    return b''.join(inv_mix_column(state[4*c:4*c+4]) for c in range(4))


def add_round_key(state: bytes, round_key: bytes) -> bytes:
    _check_state(state)
    _check_state(round_key)
    return xor_bytes(state, round_key)


def rot_word(word: bytes) -> bytes:
    if len(word) != 4:
        raise ValueError('Word must contain 4 bytes')
    return word[1:] + word[:1]


def sub_word(word: bytes) -> bytes:
    if len(word) != 4:
        raise ValueError('Word must contain 4 bytes')
    return bytes(SBOX[b] for b in word)


def rcon(round_number: int) -> bytes:
    """Return full Rcon word: RC[i] 00 00 00 (i starts at 1)."""
    if not 1 <= round_number <= 14:
        raise ValueError('Round number must be 1..14')
    rc = 1
    for _ in range(round_number - 1):
        rc = xtime(rc)
    return bytes((rc, 0, 0, 0))


def g_function(word: bytes, round_number: int) -> bytes:
    return xor_bytes(sub_word(rot_word(word)), rcon(round_number))


def expand_key(key: bytes) -> list[bytes]:
    """Return AES round keys, each 16 bytes; supports 128/192/256-bit keys."""
    if len(key) not in (16, 24, 32):
        raise ValueError('Key must contain 16, 24, or 32 bytes')
    nk = len(key) // 4
    nr = nk + 6
    words = [key[4*i:4*i+4] for i in range(nk)]
    for i in range(nk, 4*(nr+1)):
        temp = words[-1]
        if i % nk == 0:
            temp = g_function(temp, i // nk)
        elif nk > 6 and i % nk == 4:
            temp = sub_word(temp)
        words.append(xor_bytes(words[i-nk], temp))
    return [b''.join(words[4*r:4*r+4]) for r in range(nr+1)]


def recover_previous_key_aes128(current_round_key: bytes, round_number: int) -> bytes:
    """Reverse AES-128 K[r] to K[r-1]. round_number is r, 1..10."""
    if len(current_round_key) != 16 or not 1 <= round_number <= 10:
        raise ValueError('Requires 16-byte round key and round number 1..10')
    cur = [current_round_key[4*i:4*i+4] for i in range(4)]
    prev3 = xor_bytes(cur[3], cur[2])
    prev2 = xor_bytes(cur[2], cur[1])
    prev1 = xor_bytes(cur[1], cur[0])
    prev0 = xor_bytes(cur[0], g_function(prev3, round_number))
    return prev0 + prev1 + prev2 + prev3


def recover_original_key_aes128(last_round_key: bytes) -> bytes:
    key = last_round_key
    for r in range(10, 0, -1):
        key = recover_previous_key_aes128(key, r)
    return key


def encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt exactly one 16-byte AES block (no padding or mode)."""
    _check_state(plaintext)
    keys = expand_key(key)
    s = add_round_key(plaintext, keys[0])
    for r in range(1, len(keys)-1):
        s = add_round_key(mix_columns(shift_rows(sub_bytes(s))), keys[r])
    return add_round_key(shift_rows(sub_bytes(s)), keys[-1])


def decrypt_block(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt exactly one 16-byte AES block (no padding or mode)."""
    _check_state(ciphertext)
    keys = expand_key(key)
    s = add_round_key(ciphertext, keys[-1])
    for r in range(len(keys)-2, 0, -1):
        s = inv_mix_columns(add_round_key(inv_sub_bytes(inv_shift_rows(s)), keys[r]))
    return add_round_key(inv_sub_bytes(inv_shift_rows(s)), keys[0])


def encrypt_trace(plaintext: bytes, key: bytes) -> list[tuple[str, bytes]]:
    """Every intermediate encryption state, useful for hand-checking work."""
    _check_state(plaintext)
    keys = expand_key(key)
    trace = [('Input', plaintext)]
    s = add_round_key(plaintext, keys[0]); trace.append(('Initial AddRoundKey (K0)', s))
    for r in range(1, len(keys)):
        s = sub_bytes(s); trace.append((f'Round {r}: SubBytes', s))
        s = shift_rows(s); trace.append((f'Round {r}: ShiftRows', s))
        if r != len(keys)-1:
            s = mix_columns(s); trace.append((f'Round {r}: MixColumns', s))
        s = add_round_key(s, keys[r]); trace.append((f'Round {r}: AddRoundKey', s))
    return trace


if __name__ == '__main__':
    vectors = [
        ('000102030405060708090A0B0C0D0E0F', '00112233445566778899AABBCCDDEEFF', '69C4E0D86A7B0430D8CDB78070B4C55A'),
        ('000102030405060708090A0B0C0D0E0F1011121314151617', '00112233445566778899AABBCCDDEEFF', 'DDA97CA4864CDFE06EAF70A0EC0D7191'),
        ('000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F', '00112233445566778899AABBCCDDEEFF', '8EA2B7CA516745BFEAFC49904B496089'),
    ]
    for k, p, expected in vectors:
        key, plaintext = hex_bytes(k), hex_bytes(p)
        assert to_hex(encrypt_block(plaintext, key)) == expected
        assert decrypt_block(hex_bytes(expected), key) == plaintext
        print(f'AES-{len(key)*8} NIST vector: PASS')
    assert to_hex(mix_column(hex_bytes('D4 BF 5D 30'))) == '046681E5'
    assert to_hex(inv_mix_column(hex_bytes('04 66 81 E5'))) == 'D4BF5D30'
    assert to_hex(expand_key(hex_bytes('2B7E151628AED2A6ABF7158809CF4F3C'))[1]) == 'A0FAFE1788542CB123A339392A6C7605'
    assert recover_original_key_aes128(expand_key(hex_bytes('000102030405060708090A0B0C0D0E0F'))[-1]) == hex_bytes('000102030405060708090A0B0C0D0E0F')
    print('MixColumns and AES-128 key schedule: PASS')
