# Cryptography, Key Management & Secure Authentication

A small Python project demonstrating AES-256-GCM authenticated encryption, RSA-2048 digital signatures, bcrypt password hashing, and practical key-management guidance.

## Requirements
- Python 3.10+
- Install dependencies: `python -m pip install -r requirements.txt`

## Run
```bash
python demo.py
```

Run automated tests:
```bash
python -m pip install pytest
python -m pytest -v
```

## Included
- `crypto_utils.py` — reusable cryptographic functions.
- `demo.py` — end-to-end demonstration.
- `tests/test_crypto_utils.py` — automated tests.
- `SECURITY.md` — storage, access control, rotation, and operational guidance.

## Security notes
- AES-GCM uses a fresh random 96-bit nonce for each encryption. Never reuse a nonce with the same AES key.
- RSA signatures use RSA-PSS with SHA-256.
- Passwords are hashed with bcrypt; plaintext passwords are never stored.
- Private keys and production secrets are not included in this repository. Generate and store them securely.
- This project is an educational implementation, not a substitute for a security review.
