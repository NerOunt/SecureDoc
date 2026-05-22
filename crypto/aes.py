from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_KEY_SIZE = 32
AES_GCM_NONCE_SIZE = 12


def generate_aes_key() -> bytes:
    return os.urandom(AES_KEY_SIZE)


def encrypt_data(data: bytes, key: bytes) -> tuple[bytes, bytes]:
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 требует ключ длиной 32 байта.")

    nonce = os.urandom(AES_GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, associated_data=None)
    return nonce, ciphertext


def decrypt_data(nonce: bytes, ciphertext: bytes, key: bytes) -> bytes:
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 требует ключ длиной 32 байта.")

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
