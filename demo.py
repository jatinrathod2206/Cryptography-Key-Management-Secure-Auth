"""Run a self-contained demonstration of the project's security utilities."""
from cryptography.exceptions import InvalidTag
from crypto_utils import (
    generate_aes256_key, aes_gcm_encrypt, aes_gcm_decrypt,
    generate_rsa_key_pair, rsa_sign, rsa_verify,
    bcrypt_hash_password, bcrypt_verify_password,
)


def main():
    print("=== AES-256-GCM ===")
    aes_key = generate_aes256_key()
    message = b"Confidential internship project data"
    aad = b"demo-v1"
    encrypted = aes_gcm_encrypt(aes_key, message, aad)
    decrypted = aes_gcm_decrypt(
        aes_key, encrypted["nonce"], encrypted["ciphertext"], aad
    )
    print("Encryption/decryption:", "PASS" if decrypted == message else "FAIL")
    print("Nonce length:", len(encrypted["nonce"]), "bytes")
    print("Ciphertext + authentication tag:", len(encrypted["ciphertext"]), "bytes")

    print("\n=== RSA-2048 / RSA-PSS ===")
    private_key, public_key = generate_rsa_key_pair()
    signature = rsa_sign(private_key, message)
    print("Valid signature:", "PASS" if rsa_verify(public_key, message, signature) else "FAIL")
    print("Tampered message rejected:",
          "PASS" if not rsa_verify(public_key, message + b"!", signature) else "FAIL")

    print("\n=== bcrypt password hashing ===")
    password = "Example-Password-Change-Me!"
    stored_hash = bcrypt_hash_password(password)
    print("Correct password accepted:",
          "PASS" if bcrypt_verify_password(password, stored_hash) else "FAIL")
    print("Wrong password rejected:",
          "PASS" if not bcrypt_verify_password("wrong-password", stored_hash) else "FAIL")
    print("\nDemo complete. No private keys or password hashes were written to disk.")


if __name__ == "__main__":
    main()
