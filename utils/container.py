from __future__ import annotations

import hashlib
import hmac
import json
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from crypto.aes import AES_GCM_NONCE_SIZE, decrypt_data, encrypt_data, generate_aes_key
from crypto.rsa_cipher import decrypt_key, encrypt_key
from crypto.rsa_keys import load_private_key, load_public_key
from crypto.signature import sign_data, verify_signature


APP_VERSION = "1.0"
ENCRYPTED_DATA_NAME = "encrypted_data.bin"
ENCRYPTED_KEY_NAME = "encrypted_key.bin"
SIGNATURE_NAME = "signature.bin"
MANIFEST_NAME = "manifest.json"
REQUIRED_FILES = {
    ENCRYPTED_DATA_NAME,
    ENCRYPTED_KEY_NAME,
    SIGNATURE_NAME,
    MANIFEST_NAME,
}


class ContainerError(Exception):
    pass


class ContainerStructureError(ContainerError):
    pass


class SignatureVerificationError(ContainerError):
    pass


class IntegrityError(ContainerError):
    pass


@dataclass(frozen=True)
class ContainerContents:
    manifest: dict[str, Any]
    encrypted_data: bytes
    encrypted_key: bytes
    signature: bytes


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _manifest_to_canonical_bytes(manifest: dict[str, Any]) -> bytes:
    return json.dumps(
        manifest,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _missing_files_message(missing: set[str]) -> str:
    if len(missing) == 1:
        return f"отсутствует {next(iter(missing))}"
    return "отсутствуют " + ", ".join(sorted(missing))


def _make_unique_path(path: Path) -> Path:
    if not path.exists():
        return path

    for index in range(1, 1000):
        candidate = path.with_name(f"{path.stem}_{index}{path.suffix}")
        if not candidate.exists():
            return candidate

    raise ContainerError("Не удалось подобрать свободное имя файла.")


def validate_container_structure(container_file: str | Path) -> None:
    container_path = Path(container_file)
    if not container_path:
        raise ContainerStructureError("Не выбран файл контейнера.")
    if not container_path.is_file():
        raise ContainerStructureError("Файл контейнера не найден.")

    try:
        with zipfile.ZipFile(container_path, mode="r") as archive:
            names = set(archive.namelist())
            missing = REQUIRED_FILES - names
            if missing:
                raise ContainerStructureError(
                    "Контейнер повреждён или имеет неполную структуру: "
                    f"{_missing_files_message(missing)}."
                )
    except ContainerStructureError:
        raise
    except zipfile.BadZipFile as exc:
        raise ContainerStructureError(
            "Контейнер повреждён или структура неверна: файл не является корректным zip-архивом."
        ) from exc
    except Exception as exc:
        raise ContainerStructureError(
            f"Контейнер повреждён или структура неверна: {exc}"
        ) from exc


def build_signing_payload(
    manifest: dict[str, Any],
    encrypted_key: bytes,
    encrypted_data: bytes,
) -> bytes:
    manifest_bytes = _manifest_to_canonical_bytes(manifest)
    parts = [manifest_bytes, encrypted_key, encrypted_data]

    payload = bytearray(b"SDOC-SIGNING-PAYLOAD-v1\n")
    for part in parts:
        payload.extend(len(part).to_bytes(8, byteorder="big"))
        payload.extend(part)
    return bytes(payload)


def create_manifest(source_path: Path, source_data: bytes, recipient_key_size: int, signer_key_size: int) -> dict[str, Any]:
    return {
        "original_filename": source_path.name,
        "original_size": len(source_data),
        "sha256_original": sha256_hex(source_data),
        "created_at": _utc_now_iso(),
        "encryption_algorithm": "AES-256-GCM",
        "key_encryption_algorithm": f"RSA-OAEP-SHA-256 ({recipient_key_size} bit)",
        "signature_algorithm": f"RSA-PSS-SHA-256 ({signer_key_size} bit)",
        "app_version": APP_VERSION,
    }


def create_secure_container(
    source_file: str | Path,
    recipient_public_key_file: str | Path,
    sender_private_key_file: str | Path,
    output_file: str | Path,
) -> Path:
    source_path = Path(source_file)
    output_path = Path(output_file)

    if not source_path.is_file():
        raise ContainerError("Исходный файл не найден.")

    try:
        source_data = source_path.read_bytes()

        try:
            recipient_public_key = load_public_key(recipient_public_key_file)
        except Exception as exc:
            raise ContainerError("Не удалось загрузить открытый ключ получателя.") from exc

        try:
            sender_private_key = load_private_key(sender_private_key_file)
        except Exception as exc:
            raise ContainerError("Не удалось загрузить закрытый ключ отправителя для подписи.") from exc

        aes_key = generate_aes_key()
        nonce, ciphertext = encrypt_data(source_data, aes_key)
        encrypted_data = nonce + ciphertext
        encrypted_key = encrypt_key(recipient_public_key, aes_key)

        manifest = create_manifest(
            source_path=source_path,
            source_data=source_data,
            recipient_key_size=recipient_public_key.key_size,
            signer_key_size=sender_private_key.key_size,
        )
        payload = build_signing_payload(manifest, encrypted_key, encrypted_data)
        signature = sign_data(sender_private_key, payload)

        manifest_json = json.dumps(manifest, ensure_ascii=False, indent=2)
        with zipfile.ZipFile(output_path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(ENCRYPTED_DATA_NAME, encrypted_data)
            archive.writestr(ENCRYPTED_KEY_NAME, encrypted_key)
            archive.writestr(SIGNATURE_NAME, signature)
            archive.writestr(MANIFEST_NAME, manifest_json)

        return output_path
    except ContainerError:
        raise
    except Exception as exc:
        raise ContainerError(f"Не удалось создать защищённый контейнер: {exc}") from exc


def read_container(container_file: str | Path) -> ContainerContents:
    container_path = Path(container_file)
    validate_container_structure(container_path)

    try:
        with zipfile.ZipFile(container_path, mode="r") as archive:
            encrypted_data = archive.read(ENCRYPTED_DATA_NAME)
            encrypted_key = archive.read(ENCRYPTED_KEY_NAME)
            signature = archive.read(SIGNATURE_NAME)
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))

        if not isinstance(manifest, dict):
            raise ContainerStructureError("manifest.json имеет неверный формат.")
        if len(encrypted_data) <= AES_GCM_NONCE_SIZE:
            raise ContainerStructureError(
                "Контейнер повреждён или структура неверна: encrypted_data.bin слишком мал."
            )

        return ContainerContents(
            manifest=manifest,
            encrypted_data=encrypted_data,
            encrypted_key=encrypted_key,
            signature=signature,
        )
    except ContainerError:
        raise
    except zipfile.BadZipFile as exc:
        raise ContainerStructureError(
            "Контейнер повреждён или структура неверна: файл .sdoc повреждён."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ContainerStructureError(
            "Контейнер повреждён или структура неверна: manifest.json содержит неверный JSON."
        ) from exc
    except Exception as exc:
        raise ContainerError(f"Не удалось прочитать контейнер: {exc}") from exc


def read_manifest(container_file: str | Path) -> dict[str, Any]:
    return read_container(container_file).manifest


def verify_container_signature(
    container_file: str | Path,
    sender_public_key_file: str | Path,
) -> bool:
    try:
        contents = read_container(container_file)
        try:
            sender_public_key = load_public_key(sender_public_key_file)
        except Exception as exc:
            raise ContainerError("Не удалось загрузить открытый ключ отправителя.") from exc

        payload = build_signing_payload(
            contents.manifest,
            contents.encrypted_key,
            contents.encrypted_data,
        )
        return verify_signature(sender_public_key, contents.signature, payload)
    except ContainerError:
        raise
    except Exception as exc:
        raise ContainerError(f"Не удалось проверить подпись: {exc}") from exc


def create_tampered_container(container_file: str | Path, output_file: str | Path | None = None) -> Path:
    source_path = Path(container_file)
    validate_container_structure(source_path)

    if output_file is None:
        output_path = _make_unique_path(source_path.with_name(f"{source_path.stem}_tampered.sdoc"))
    else:
        output_path = Path(output_file)

    try:
        was_tampered = False
        with zipfile.ZipFile(source_path, mode="r") as src, zipfile.ZipFile(
            output_path,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
        ) as dst:
            for item in src.infolist():
                data = src.read(item.filename)
                if item.filename == ENCRYPTED_DATA_NAME and data:
                    changed = bytearray(data)
                    changed[-1] ^= 0x01
                    data = bytes(changed)
                    was_tampered = True
                dst.writestr(item, data)

        if not was_tampered:
            raise ContainerStructureError(
                "Контейнер повреждён или структура неверна: encrypted_data.bin пуст."
            )

        return output_path
    except ContainerError:
        raise
    except Exception as exc:
        raise ContainerError(f"Не удалось создать тест подмены контейнера: {exc}") from exc


def _safe_original_filename(manifest: dict[str, Any]) -> str:
    filename = str(manifest.get("original_filename") or "restored_document")
    return Path(filename).name or "restored_document"


def _make_unique_output_path(output_dir: Path, filename: str) -> Path:
    candidate = output_dir / filename
    if not candidate.exists():
        return candidate

    stem = candidate.stem
    suffix = candidate.suffix
    for index in range(1, 1000):
        numbered = output_dir / f"{stem}_restored_{index}{suffix}"
        if not numbered.exists():
            return numbered

    raise ContainerError("Не удалось подобрать имя для восстановленного файла.")


def decrypt_container(
    container_file: str | Path,
    recipient_private_key_file: str | Path,
    sender_public_key_file: str | Path,
    output_dir: str | Path,
) -> Path:
    try:
        contents = read_container(container_file)

        if not verify_container_signature(container_file, sender_public_key_file):
            raise SignatureVerificationError(
                "Подпись недействительна: контейнер был изменён или ключ не соответствует."
            )

        try:
            recipient_private_key = load_private_key(recipient_private_key_file)
        except Exception as exc:
            raise ContainerError("Не удалось загрузить закрытый ключ получателя.") from exc

        try:
            aes_key = decrypt_key(recipient_private_key, contents.encrypted_key)
        except Exception as exc:
            raise ContainerError(
                "Не удалось расшифровать контейнер. Возможно, выбран неверный ключ."
            ) from exc

        nonce = contents.encrypted_data[:AES_GCM_NONCE_SIZE]
        ciphertext = contents.encrypted_data[AES_GCM_NONCE_SIZE:]
        try:
            source_data = decrypt_data(nonce, ciphertext, aes_key)
        except InvalidTag as exc:
            raise ContainerError(
                "Не удалось расшифровать контейнер. Данные повреждены или выбран неверный ключ."
            ) from exc

        expected_hash = str(contents.manifest.get("sha256_original", ""))
        actual_hash = sha256_hex(source_data)
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise IntegrityError(
                "Контрольная сумма SHA-256 не совпала. Восстановленный файл повреждён."
            )

        target_dir = Path(output_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        target_path = _make_unique_output_path(target_dir, _safe_original_filename(contents.manifest))
        target_path.write_bytes(source_data)
        return target_path
    except ContainerError:
        raise
    except Exception as exc:
        raise ContainerError(f"Не удалось расшифровать контейнер: {exc}") from exc
