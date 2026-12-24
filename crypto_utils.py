"""Cryptographic helpers for AES-GCM, RSA-PSS signatures, and bcrypt."""
import os
import bcrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature, InvalidTag


def generate_aes256_key() -> bytes:
    """Generate a cryptographically secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> dict:
    """Encrypt bytes with AES-256-GCM and a fresh 96-bit nonce."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": ciphertext}


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                    aad: bytes | None = None) -> bytes:
    """Decrypt and authenticate; raises InvalidTag if data/AAD was altered."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be exactly 12 bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def generate_rsa_key_pair():
    """Generate an RSA-2048 key pair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def private_key_to_pem(private_key, password: bytes | None = None) -> bytes:
    """Serialize private key as PEM; encrypt it when a password is supplied."""
    encryption = (serialization.BestAvailableEncryption(password)
                  if password else serialization.NoEncryption())
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def public_key_to_pem(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def rsa_sign(private_key, message: bytes) -> bytes:
    """Create an RSA-PSS/SHA-256 digital signature."""
    return private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def rsa_verify(public_key, message: bytes, signature: bytes) -> bool:
    """Return False for invalid signatures rather than leaking exceptions."""
    try:
        public_key.verify(
            signature, message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def bcrypt_hash_password(password: str, rounds: int = 12) -> bytes:
    """Hash a password using bcrypt with a random salt and configurable cost."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if not 4 <= rounds <= 16:
        raise ValueError("bcrypt rounds must be between 4 and 16")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds))


def bcrypt_verify_password(password: str, password_hash: bytes) -> bool:
    """Verify a password against its stored bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash)
    except (ValueError, TypeError, AttributeError):
        return False
