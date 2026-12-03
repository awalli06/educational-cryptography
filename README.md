# Educational Cryptography Toolkit

Pure-Python study implementations and worked helpers for symmetric ciphers, hashes, number theory, and public-key cryptography.

## Features

- AES block encryption/decryption and intermediate-state tracing
- SHA-256 study helpers
- Elliptic-curve arithmetic, ECDH, and ECDSA examples
- Discrete-log methods and Diffie–Hellman/ElGamal demonstrations
- RSA and modular arithmetic helpers

## Run locally

Python 3.10+, standard library only for the included modules.

```sh
python3 aes_toolkit.py
python3 sha256_quiz_helpers.py
python3 -c "import elliptic_curves_quiz as e; e.self_test()"
```

Import individual functions for small worked examples. Read each module docstring for conventions and parameter assumptions.

## Status and limitations

Educational mathematics and study code, not production cryptography. Several routines use tiny parameters, brute force, or classroom signature conventions. No claim is made that these are secure replacements for established cryptography libraries. Existing embedded checks cover selected examples rather than every function.

## Credits

Collected from Alhan Walli’s cryptography study files. Source comments and references are retained. This repository presents educational implementations, not novel cryptographic designs.
