# Security and Key-Management Guidelines

## Secret storage
- Never commit private keys, AES keys, production passwords, API tokens, or `.env` files.
- Use a managed secrets manager or hardware-backed KMS/HSM in production.
- Restrict secret access by least privilege and separate duties where practical.
- Encrypt backups and restrict access to backup encryption keys.
- Keep development, staging, and production secrets separate.
- Do not print secrets, passwords, plaintext sensitive data, or private-key material in logs.

## Key generation and use
- Generate keys with a cryptographically secure random number generator or a trusted KMS.
- Use AES-256-GCM for authenticated encryption. Generate a unique 96-bit nonce for every encryption under a given key. Store the nonce with ciphertext; it is not secret.
- Authenticate relevant metadata with GCM additional authenticated data (AAD).
- Use RSA keys of at least 2048 bits and modern signature padding (RSA-PSS with SHA-256).
- Protect private keys with access controls and encryption at rest. Prefer non-exportable KMS/HSM keys where available.
- Do not reuse keys across unrelated purposes. Use separate keys for encryption and signing.

## Rotation and revocation
- Define an owner, purpose, creation date, and rotation schedule for every key.
- Rotate keys on a defined schedule and immediately after suspected compromise or staff/access changes.
- Version keys. During planned rotation, support decrypting old data with the old key while encrypting new data with the new key.
- Re-encrypt retained data where required, then securely retire and revoke old keys.
- Maintain a documented recovery process and test it.

## Password handling
- Store only salted password hashes, never plaintext or reversible password encryption.
- bcrypt generates a unique salt. Select a work factor by benchmarking on production-class hardware; this demo defaults to cost 12.
- Revisit the cost factor as hardware improves. Consider Argon2id for new systems where available.
- Apply rate limiting, account lockout/risk controls, and multi-factor authentication at the application layer.
- Password reset tokens should be random, short-lived, single-use, and stored hashed.

## Operational checklist
- [ ] Secrets are excluded from source control.
- [ ] Access is least-privilege and audited.
- [ ] Key rotation and revocation are documented and tested.
- [ ] Backups and recovery keys are protected.
- [ ] Dependencies are updated and vulnerability-scanned.
- [ ] Security-sensitive errors do not disclose secret material.
