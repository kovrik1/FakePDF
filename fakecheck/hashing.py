"""Идентификация файлов и вычисление криптографических хешей.

Модуль намеренно не зависит от остальных частей пакета: он работает
с «сырыми» байтами и используется как PDF-, так и графическим анализом.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

# Сигнатуры (magic bytes), по которым определяется реальный тип файла.
# Порядок проверки не важен, так как префиксы не пересекаются.
_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", "pdf"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
)

# Допустимые расширения для каждого определённого типа файла.
_ALLOWED_EXTENSIONS: dict[str, set[str]] = {
    "pdf": {".pdf"},
    "jpeg": {".jpg", ".jpeg"},
    "png": {".png"},
    "webp": {".webp"},
    "tiff": {".tif", ".tiff"},
}


def compute_hashes(data: bytes) -> dict:
    """Вычислить SHA-256, MD5 и размер файла.

    Аргументы:
        data: полное содержимое файла.

    Возвращает словарь ``{"sha256": str, "md5": str, "size_bytes": int}``.
    """
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "size_bytes": len(data),
    }


def detect_file_type(data: bytes, filename: str) -> dict:
    """Определить тип файла по сигнатуре и сравнить его с расширением.

    Аргументы:
        data: первые байты (можно весь файл) содержимого.
        filename: исходное имя файла, из которого берётся расширение.

    Возвращает словарь с ключами ``file_type``, ``extension``,
    ``extension_match`` и ``magic_hex``. Для неизвестной сигнатуры
    ``extension_match`` всегда равно ``False``.
    """
    file_type = "unknown"
    for signature, detected in _MAGIC_SIGNATURES:
        if data.startswith(signature):
            file_type = detected
            break

    # WebP использует контейнер RIFF, поэтому одной проверки префикса мало:
    # тип "WEBP" записан в байтах 8..12 после размера чанка.
    if (
        file_type == "unknown"
        and data.startswith(b"RIFF")
        and len(data) >= 12
        and data[8:12] == b"WEBP"
    ):
        file_type = "webp"

    extension = Path(filename).suffix.lower()
    allowed = _ALLOWED_EXTENSIONS.get(file_type)
    extension_match = bool(allowed and extension in allowed)

    return {
        "file_type": file_type,
        "extension": extension,
        "extension_match": extension_match,
        "magic_hex": data[:8].hex(),
    }
