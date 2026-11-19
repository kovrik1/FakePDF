"""Криминалистический анализ растровых изображений.

Реализованы два независимых метода:
- чтение EXIF-метаданных (в первую очередь поля Software);
- ELA (Error Level Analysis) - поиск локально неоднородных областей,
  которые обычно появляются после вставки или повторного сжатия фрагмента.
"""

from __future__ import annotations

import io

import numpy as np
from PIL import ExifTags, Image

from .hashing import compute_hashes, detect_file_type

# Редакторы, наличие которых в EXIF Software повышает риск.
_EDITOR_MARKERS: tuple[str, ...] = (
    "Photoshop",
    "GIMP",
    "Snapseed",
    "PicsArt",
    "Canva",
    "Lightroom",
    "Paint",
)

# Тег Exif IFD: вложенный блок с датами съёмки и параметрами камеры.
_EXIF_IFD_TAG = 0x8769


def _serializable(value: object) -> str | int | float | None:
    """Привести значение EXIF к простому сериализуемому виду."""
    if value is None or isinstance(value, (int, float, str)):
        if isinstance(value, str):
            return value.strip()
        return value
    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace").strip("\x00 ")
        return decoded or value.hex()
    if isinstance(value, (tuple, list)):
        return ", ".join(str(item) for item in value)
    return str(value)


def extract_exif_info(img: Image.Image) -> dict:
    """Извлечь читаемые EXIF-теги и определить редакторы.

    Вложенный Exif IFD читается отдельно и объединяется с верхним уровнем,
    чтобы поля вроде ``DateTimeOriginal`` попали в результат.

    Возвращает словарь ``has_exif``, ``tags``, ``software`` и
    ``detected_editors``.
    """
    tags: dict[str, str | int | float | None] = {}
    try:
        exif = img.getexif()
    except Exception:
        exif = {}

    def _read_ifd(ifd: object) -> None:
        try:
            items = ifd.items()  # type: ignore[attr-defined]
        except Exception:
            return
        for tag_id, raw_value in items:
            name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id:#06x}")
            try:
                value = _serializable(raw_value)
            except Exception:
                value = str(raw_value)
            # Не перезаписываем более специфичное значение верхнего уровня.
            tags.setdefault(str(name), value)

    if exif:
        _read_ifd(exif)
        try:
            nested = exif.get_ifd(_EXIF_IFD_TAG)
        except Exception:
            nested = None
        if nested:
            _read_ifd(nested)

    software_value = tags.get("Software")
    software = str(software_value) if software_value not in (None, "") else None

    detected_editors: list[str] = []
    if software:
        software_lower = software.lower()
        for editor in _EDITOR_MARKERS:
            if editor.lower() in software_lower and editor not in detected_editors:
                detected_editors.append(editor)

    # Некоторые файлы содержат пустой блок EXIF; Software без других тегов
    # тоже считается наличием метаданных.
    has_exif = bool(tags)

    return {
        "has_exif": has_exif,
        "tags": tags,
        "software": software,
        "detected_editors": detected_editors,
    }


def run_ela(
    img: Image.Image,
    quality: int = 90,
    scale: int = 18,
) -> tuple[Image.Image, dict]:
    """Выполнить Error Level Analysis и вернуть карту ошибок и статистику.

    Изображение пересохраняется в JPEG с заданным качеством, после чего
    вычисляется абсолютная разница. Для наглядности разница умножается
    на ``scale`` и ограничивается диапазоном 0..255, а статистика считается
    по сырым значениям ошибки.

    Аргументы:
        img: исходное изображение в любом режиме.
        quality: качество повторного сжатия JPEG.
        scale: коэффициент усиления яркости для визуальной карты.

    Возвращает кортеж ``(ela_image, stats)``.
    """
    rgb = img.convert("RGB")
    buffer = io.BytesIO()
    rgb.save(buffer, format="JPEG", quality=int(quality))
    buffer.seek(0)

    with Image.open(buffer) as recompressed:
        recompressed = recompressed.convert("RGB")
        original_array = np.asarray(rgb, dtype=np.int16)
        recompressed_array = np.asarray(recompressed, dtype=np.int16)

    # Абсолютная ошибка по каналам, приведённая к диапазону 0..255.
    diff = np.abs(original_array - recompressed_array).astype(np.float64)
    diff = np.clip(diff, 0.0, 255.0)

    enhanced = np.clip(diff * float(scale), 0.0, 255.0).astype(np.uint8)
    ela_image = Image.fromarray(enhanced, mode="RGB")

    mean_error = float(np.mean(diff))
    max_error = float(np.max(diff))
    p99_error = float(np.percentile(diff, 99))
    high_contrast_ratio = float(p99_error / max(mean_error, 1e-6))

    stats = {
        "mean_error": mean_error,
        "max_error": max_error,
        "p99_error": p99_error,
        "high_contrast_ratio": high_contrast_ratio,
    }
    return ela_image, stats


def analyze_image(data: bytes, filename: str = "image.jpg") -> dict:
    """Выполнить полный анализ изображения.

    Важно: EXIF читается сразу после открытия и до приведения к RGB,
    поскольку операция ``convert`` не сохраняет метаданные.

    Возвращает словарь с хешами, типом файла, параметрами изображения,
    EXIF, ELA-картой и статистикой ELA.
    """
    hashes = compute_hashes(data)
    file_type = detect_file_type(data, filename)

    with Image.open(io.BytesIO(data)) as opened:
        exif = extract_exif_info(opened)
        width, height = opened.size
        image_info = {
            "format": opened.format or "unknown",
            "width": int(width),
            "height": int(height),
            "mode": opened.mode,
        }

        # ELA работает с полной копией, чтобы не зависеть от ленивой загрузки.
        ela_image, ela_stats = run_ela(opened.convert("RGB"))

    return {
        "filename": filename,
        "hashes": hashes,
        "file_type": file_type,
        "image_info": image_info,
        "exif": exif,
        "ela_image": ela_image,
        "ela_stats": ela_stats,
    }
