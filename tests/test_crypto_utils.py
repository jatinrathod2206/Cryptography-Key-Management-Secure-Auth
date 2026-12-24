import pytest
from cryptography.exceptions import InvalidTag
from crypto_utils import (
    generate_aes256_key, aes_gcm_encrypt, aes_gcm_decrypt,
    generate_rsa_key_pair, rsa_sign, rsa_verify,
    bcrypt_hash_password, bcrypt_verify_password,
)


def test_aes_gcm_round_trip():
    key = generate_aes256_key()
    data = b"secret message"
    aad = b"metadata"
    result = aes_gcm_encrypt(key, data, aad)
    assert len(result["nonce"]) == 12
    assert aes_gcm_decrypt(key, result["nonce"], result["ciphertext"], aad) == data


def test_aes_gcm_detects_tampering():
    key = generate_aes256_key()
    result = aes_gcm_encrypt(key, b"hello")
    changed = bytearray(result["ciphertext"])
    changed[0] ^= 1
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(key, result["nonce"], bytes(changed))


def test_aes_gcm_rejects_wrong_aad():
    key = generate_aes256_key()
    result = aes_gcm_encrypt(key, b"hello", b"right")
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(key, result["nonce"], result["ciphertext"], b"wrong")


def test_rsa_signature_valid_and_tampered():
    private, public = generate_rsa_key_pair()
    signature = rsa_sign(private, b"message")
    assert rsa_verify(public, b"message", signature)
    assert not rsa_verify(public, b"changed", signature)


def test_bcrypt_password_verification():
    hashed = bcrypt_hash_password("correct horse battery staple", rounds=4)
    assert bcrypt_verify_password("correct horse battery staple", hashed)
    assert not bcrypt_verify_password("incorrect", hashed)


def test_bcrypt_uses_distinct_salts():
    first = bcrypt_hash_password("same password", rounds=4)
    second = bcrypt_hash_password("same password", rounds=4)
    assert first != second
