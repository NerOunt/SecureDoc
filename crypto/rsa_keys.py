from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


DEFAULT_RSA_KEY_SIZE = 3072
PUBLIC_EXPONENT = 65537


def generate_private_key(key_size: int = DEFAULT_RSA_KEY_SIZE) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=key_size,
    )


def save_private_key(
    private_key: rsa.RSAPrivateKey,
    path: str | Path,
    password: bytes | None = None,
) -> None:
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    Path(path).write_bytes(pem)


def save_public_key(public_key: rsa.RSAPublicKey, path: str | Path) -> None:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(pem)


def load_private_key(path: str | Path, password: bytes | None = None) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Файл не содержит RSA-закрытый ключ.")
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Файл не содержит RSA-открытый ключ.")
    return key


def generate_and_save_key_pair(
    private_key_path: str | Path,
    public_key_path: str | Path,
    key_size: int = DEFAULT_RSA_KEY_SIZE,
) -> tuple[Path, Path]:
    private_key = generate_private_key(key_size=key_size)
    public_key = private_key.public_key()

    private_path = Path(private_key_path)
    public_path = Path(public_key_path)
    save_private_key(private_key, private_path)
    save_public_key(public_key, public_path)
    return private_path, public_path
