"""Извлечение метаданных изображения и поиск следов редактирования.

Модуль работает по возможности только на стандартной библиотеке и Pillow:
все необязательные источники (c2pa, exiftool) подключаются безопасно и не
влияют на основной результат. Это позволяет использовать модуль в среде без
дополнительных системных утилит.

Основные источники сведений:
- EXIF (IFD0, ExifIFD и GPSInfo), включая встроенную миниатюру;
- XMP-пакет (xmp/xmpMM/stEvt) и историю действий редакторов;
- IPTC, ICC-профиль и текстовые чанки PNG;
- таблицы квантования JPEG (DQT);
- опционально C2PA и exiftool.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ElementTree
from datetime import datetime

import numpy as np
from PIL import ExifTags, Image, ImageCms

try:  # В некоторых сборках Pillow IPTC-плагин может отсутствовать.
    from PIL import IptcImagePlugin
except Exception:  # pragma: no cover - зависит от сборки Pillow
    IptcImagePlugin = None  # type: ignore[assignment]


# Редакторы, наличие которых в метаданных повышает риск.
EDITOR_MARKERS: tuple[str, ...] = (
    "Photoshop",
    "GIMP",
    "Snapseed",
    "PicsArt",
    "Canva",
    "Lightroom",
    "Paint",
    "Affinity",
    "Pixelmator",
    "Photopea",
    "Corel",
    "Illustrator",
    "Figma",
    "Krita",
    "ACDSee",
    "FaceApp",
    "Remini",
    "Meitu",
)

# Маркеры генеративных моделей и пайплайнов синтеза изображений.
AI_MARKERS: tuple[str, ...] = (
    "parameters",
    "prompt",
    "workflow",
    "ComfyUI",
    "Midjourney",
    "DALL-E",
    "Stable Diffusion",
    "NovelAI",
    "Automatic1111",
    "InvokeAI",
    "Dream",
)

# Тег Exif IFD: вложенный блок с датами съёмки и параметрами камеры.
_EXIF_IFD_TAG = 0x8769
# Тег GPS IFD: координаты и служебные поля геолокации.
_GPS_IFD_TAG = 0x8825

_GPS_TAGS = getattr(ExifTags, "GPSTAGS", {})

# Ключи PIL ``img.info``, которые содержат двоичные данные, а не текст.
_BINARY_INFO_KEYS = {
    "exif",
    "icc_profile",
    "xmp",
    "transparency",
    "dpi",
    "jfif",
    "jfif_version",
    "jfif_unit",
    "jfif_density",
    "gamma",
}

_IPTC_TAGS: dict[tuple[int, int], str] = {
    (2, 5): "ObjectName",
    (2, 15): "Category",
    (2, 20): "SupplementalCategory",
    (2, 25): "Keywords",
    (2, 40): "SpecialInstructions",
    (2, 55): "DateCreated",
    (2, 60): "TimeCreated",
    (2, 65): "OriginatingProgram",
    (2, 70): "ProgramVersion",
    (2, 80): "By-line",
    (2, 85): "By-lineTitle",
    (2, 90): "City",
    (2, 95): "Sub-location",
    (2, 101): "Country",
    (2, 105): "Headline",
    (2, 110): "Credit",
    (2, 115): "Source",
    (2, 116): "CopyrightNotice",
    (2, 118): "Contact",
    (2, 120): "Caption",
    (2, 122): "Writer",
}

# Стандартные таблицы квантования IJG (в естественном порядке, не зигзаг).
_STD_LUMA_TABLE: tuple[int, ...] = (
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 100, 99,
)

_STD_CHROMA_TABLE: tuple[int, ...] = (
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
)


def _serializable(value: object) -> str | int | float | None:
    """Привести значение метаданных к простому сериализуемому виду."""
    if value is None or isinstance(value, (int, float, str)):
        if isinstance(value, str):
            return value.strip()
        return value

    # Pillow представляет рациональные числа EXIF отдельным типом.
    numerator = getattr(value, "numerator", None)
    denominator = getattr(value, "denominator", None)
    if numerator is not None and denominator is not None:
        try:
            if denominator:
                return float(numerator) / float(denominator)
        except Exception:
            pass

    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace").strip("\x00 ")
        return decoded or value.hex()
    if isinstance(value, (tuple, list)):
        return ", ".join(str(_serializable(item)) for item in value)
    return str(value)


def _read_ifd(
    ifd: object,
    tag_map: dict[int, str],
    target: dict[str, str | int | float | None],
) -> None:
    """Прочитать один IFD в общий словарь, не перезаписывая значения."""
    try:
        items = ifd.items()  # type: ignore[attr-defined]
    except Exception:
        return
    for tag_id, raw_value in items:
        name = tag_map.get(tag_id, f"Tag_{tag_id:#06x}")
        try:
            value = _serializable(raw_value)
        except Exception:
            value = str(raw_value)
        target.setdefault(str(name), value)


def _extract_exif(img: Image.Image) -> dict[str, str | int | float | None]:
    """Извлечь IFD0, ExifIFD (0x8769) и GPSInfo (0x8825)."""
    tags: dict[str, str | int | float | None] = {}
    try:
        exif = img.getexif()
    except Exception:
        exif = None

    if not exif:
        return tags

    _read_ifd(exif, ExifTags.TAGS, tags)
    for ifd_tag, tag_map in (
        (_EXIF_IFD_TAG, ExifTags.TAGS),
        (_GPS_IFD_TAG, _GPS_TAGS),
    ):
        try:
            nested = exif.get_ifd(ifd_tag)
        except Exception:
            nested = None
        if nested:
            _read_ifd(nested, tag_map, tags)
    return tags


def _find_markers(text: str, markers: tuple[str, ...]) -> list[str]:
    """Найти маркеры (без учёта регистра) и вернуть их в исходном написании."""
    found: list[str] = []
    if not text:
        return found
    lowered = text.lower()
    for marker in markers:
        if marker.lower() in lowered and marker not in found:
            found.append(marker)
    return found


_DATE_RE = re.compile(
    r"(?P<year>\d{4})[:\-/](?P<month>\d{2})[:\-/](?P<day>\d{2})"
    r"(?:[ T](?P<hour>\d{2}):(?P<minute>\d{2})(?::(?P<second>\d{2}))?)?"
)


def _parse_exif_date(value: object) -> datetime | None:
    """Разобрать дату EXIF вида ``YYYY:MM:DD HH:MM:SS``."""
    if value is None:
        return None
    text = str(value).strip().strip("\x00")
    if not text:
        return None
    match = _DATE_RE.search(text)
    if not match:
        return None
    parts = match.groupdict()
    try:
        return datetime(
            int(parts["year"]),
            int(parts["month"]),
            int(parts["day"]),
            int(parts["hour"] or 0),
            int(parts["minute"] or 0),
            int(parts["second"] or 0),
        )
    except Exception:
        return None


def _extract_thumbnail_bytes(data: bytes, img: Image.Image) -> bytes | None:
    """Найти встроенную в EXIF миниатюру JPEG.

    Сначала используется IFD1 (теги 0x0201/0x0202), затем - прямой поиск
    маркера SOI после заголовка EXIF. Второй способ покрывает файлы, где
    смещения IFD1 повреждены или отсутствуют.
    """
    # 1. Смещение и длина из IFD1.
    try:
        exif = img.getexif()
        ifd1 = exif.get_ifd(1) or {}
        offset = ifd1.get(0x0201)
        length = ifd1.get(0x0202)
        if offset is not None:
            exif_pos = data.find(b"Exif\x00\x00")
            tiff_start = exif_pos + 6 if exif_pos >= 0 else 0
            candidates = [tiff_start + int(offset)]
            # На случай, если смещение уже абсолютное.
            candidates.append(int(offset))
            for start in candidates:
                if start < 0 or start >= len(data):
                    continue
                end = start + int(length) if length else len(data)
                blob = data[start:end]
                if blob.startswith(b"\xff\xd8"):
                    try:
                        with Image.open(io.BytesIO(blob)) as candidate:
                            candidate.load()
                        return blob
                    except Exception:
                        continue
    except Exception:
        pass

    # 2. Прямой поиск встроенного JPEG после начала EXIF/TIFF-блока.
    exif_pos = data.find(b"Exif\x00\x00")
    search_from = exif_pos + 6 + 8 if exif_pos >= 0 else 12
    position = data.find(b"\xff\xd8\xff", max(0, search_from))
    while position != -1:
        end = data.find(b"\xff\xd9", position + 3)
        if end != -1:
            blob = data[position : end + 2]
            try:
                with Image.open(io.BytesIO(blob)) as candidate:
                    candidate.load()
                    if candidate.width >= 8 and candidate.height >= 8:
                        return blob
            except Exception:
                pass
        position = data.find(b"\xff\xd8\xff", position + 2)
    return None


def _check_thumbnail(data: bytes, img: Image.Image) -> dict:
    """Сравнить встроенную миниатюру с уменьшенной основной картинкой."""
    result: dict = {
        "has_thumbnail": False,
        "similarity": None,
        "mismatch": False,
        "thumbnail_image": None,
    }
    blob = _extract_thumbnail_bytes(data, img)
    if not blob:
        return result

    try:
        with Image.open(io.BytesIO(blob)) as thumbnail:
            thumbnail.load()
            thumb_image = thumbnail.copy()
    except Exception:
        return result

    result["has_thumbnail"] = True
    result["thumbnail_image"] = thumb_image

    try:
        thumb_gray = thumb_image.convert("L")
        if thumb_gray.width <= 0 or thumb_gray.height <= 0:
            return result
        # Основное изображение приводится к размеру миниатюры, после чего
        # сравниваются нормализованные массивы яркости.
        main_gray = img.convert("L").resize(
            thumb_gray.size, Image.Resampling.LANCZOS
        )
        main_array = np.asarray(main_gray, dtype=np.float32)
        thumb_array = np.asarray(thumb_gray, dtype=np.float32)
        if main_array.shape != thumb_array.shape:
            return result
        diff = np.abs(main_array - thumb_array)
        similarity = 1.0 - float(np.mean(diff)) / 255.0
        similarity = max(0.0, min(1.0, similarity))
        result["similarity"] = similarity
        result["mismatch"] = bool(similarity < 0.72)
    except Exception:
        pass
    return result


def _local_name(tag: object) -> str:
    """Вернуть локальное имя XML-тега без namespace."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _element_text(element: ElementTree.Element) -> str:
    """Собрать текст элемента, включая вложенный и атрибут rdf:resource."""
    text = "".join(element.itertext()).strip()
    if text:
        return text
    for key, value in element.attrib.items():
        if _local_name(key) == "resource" and value:
            return str(value).strip()
    return ""


def _find_first_text(
    root: ElementTree.Element, local_names: tuple[str, ...]
) -> str | None:
    """Найти текст первого элемента с одним из локальных имён."""
    for element in root.iter():
        if _local_name(element.tag) in local_names:
            text = _element_text(element)
            if text:
                return text
    return None


def _extract_xmp_history(root: ElementTree.Element) -> list[dict]:
    """Извлечь события xmpMM:History (stEvt:*)."""
    history: list[dict] = []
    for element in root.iter():
        if _local_name(element.tag) != "History":
            continue
        for item in element.iter():
            if _local_name(item.tag) != "li":
                continue
            event = {
                "action": None,
                "software_agent": None,
                "when": None,
                "changed": None,
            }
            # В XMP stEvt:* чаще хранится в атрибутах rdf:li, но
            # встречается и вложенными элементами — поддерживаем оба вида.
            for attribute_name, attribute_value in item.attrib.items():
                name = _local_name(attribute_name)
                text = str(attribute_value).strip()
                if not text:
                    continue
                if name == "action":
                    event["action"] = event["action"] or text
                elif name == "softwareAgent":
                    event["software_agent"] = event["software_agent"] or text
                elif name == "when":
                    event["when"] = event["when"] or text
                elif name == "changed":
                    event["changed"] = event["changed"] or text
            for child in item.iter():
                name = _local_name(child.tag)
                if name == "action":
                    event["action"] = event["action"] or _element_text(child)
                elif name == "softwareAgent":
                    event["software_agent"] = (
                        event["software_agent"] or _element_text(child)
                    )
                elif name == "when":
                    event["when"] = event["when"] or _element_text(child)
                elif name == "changed":
                    event["changed"] = event["changed"] or _element_text(child)
            if any(value for value in event.values()):
                history.append(event)
        break
    return history


def _extract_xmp(data: bytes, img: Image.Image) -> dict:
    """Извлечь XMP-пакет и историю редактирования."""
    result: dict = {
        "present": False,
        "creator_tool": None,
        "create_date": None,
        "modify_date": None,
        "metadata_date": None,
        "document_id": None,
        "instance_id": None,
        "history": [],
        "detected_editors": [],
        "ai_markers": [],
    }

    xmp_text = ""
    try:
        decoded = data.decode("utf-8", errors="replace")
    except Exception:
        decoded = ""

    start = decoded.find("<x:xmpmeta")
    if start == -1:
        start = decoded.find("<xmpmeta")
    if start != -1:
        is_prefixed = decoded.startswith("<x:xmpmeta", start)
        end_marker = "</x:xmpmeta>" if is_prefixed else "</xmpmeta>"
        end = decoded.find(end_marker, start)
        if end != -1:
            xmp_text = decoded[start : end + len(end_marker)]

    # Иногда XMP хранится отдельным чанком и не встречается в сырых байтах
    # в ожидаемом виде (например, сжатый PNG zTXt).
    if not xmp_text:
        info_xmp = img.info.get("xmp")
        if isinstance(info_xmp, bytes):
            xmp_text = info_xmp.decode("utf-8", errors="replace")
        elif isinstance(info_xmp, str):
            xmp_text = info_xmp

    if not xmp_text:
        return result

    result["present"] = True
    result["detected_editors"] = _find_markers(xmp_text, EDITOR_MARKERS)
    result["ai_markers"] = _find_markers(xmp_text, AI_MARKERS)

    try:
        root = ElementTree.fromstring(xmp_text)
    except Exception:
        return result

    result["creator_tool"] = _find_first_text(root, ("CreatorTool",))
    result["create_date"] = _find_first_text(root, ("CreateDate",))
    result["modify_date"] = _find_first_text(root, ("ModifyDate",))
    result["metadata_date"] = _find_first_text(root, ("MetadataDate",))
    result["document_id"] = _find_first_text(root, ("DocumentID",))
    result["instance_id"] = _find_first_text(root, ("InstanceID",))
    result["history"] = _extract_xmp_history(root)

    # Дополнительно сканируем извлечённые значения: CreatorTool и история
    # могут содержать название редактора, отсутствующее в остальном XML.
    extra_text = " ".join(
        str(value)
        for value in (
            result["creator_tool"],
            result["document_id"],
            result["instance_id"],
            *(
                f"{event.get('software_agent') or ''} {event.get('action') or ''}"
                for event in result["history"]
            ),
        )
        if value
    )
    for editor in _find_markers(extra_text, EDITOR_MARKERS):
        if editor not in result["detected_editors"]:
            result["detected_editors"].append(editor)
    for marker in _find_markers(extra_text, AI_MARKERS):
        if marker not in result["ai_markers"]:
            result["ai_markers"].append(marker)
    return result


def _extract_iptc(img: Image.Image) -> dict:
    """Безопасно извлечь основные IPTC-теги через Pillow."""
    result: dict = {"available": False, "tags": {}}
    if IptcImagePlugin is None:
        return result

    try:
        info = IptcImagePlugin.getiptcinfo(img)
    except Exception:
        info = None
    if not info:
        return result

    result["available"] = True
    tags: dict[str, object] = {}
    for key, value in info.items():
        if isinstance(key, tuple) and len(key) == 2:
            record, dataset = key
        else:
            continue
        name = _IPTC_TAGS.get((int(record), int(dataset)), f"IPTC_{record}:{dataset}")
        tags[name] = _serializable(value)
    result["tags"] = tags
    return result


def _extract_icc(img: Image.Image) -> dict:
    """Проверить ICC-профиль и его описание."""
    result: dict = {
        "present": False,
        "description": None,
        "suspicious_profile": False,
    }
    icc_bytes = img.info.get("icc_profile")
    if not icc_bytes:
        return result

    result["present"] = True
    description = None
    try:
        profile = ImageCms.ImageCmsProfile(io.BytesIO(icc_bytes))
        description = ImageCms.getProfileDescription(profile)
        if isinstance(description, bytes):
            description = description.decode("utf-8", errors="replace")
        description = str(description).strip() if description else None
    except Exception:
        description = None

    result["description"] = description or None
    probe = (description or "").lower()
    suspicious = "adobe" in probe or "photoshop" in probe
    if not suspicious:
        try:
            raw_probe = bytes(icc_bytes[:8192]).lower()
            suspicious = b"adobe" in raw_probe or b"photoshop" in raw_probe
        except Exception:
            suspicious = False
    result["suspicious_profile"] = bool(suspicious)
    return result


def _looks_like_text(value: str) -> bool:
    """Проверить, что строка похожа на текст, а не на двоичные данные."""
    sample = value[:200]
    if not sample:
        return False
    printable = sum(
        1 for char in sample if char.isprintable() or char in "\r\n\t"
    )
    return printable >= max(1, int(len(sample) * 0.9))


def _extract_png_chunks(data: bytes, img: Image.Image) -> dict:
    """Извлечь текстовые чанки PNG (tEXt/iTXt/zTXt) из ``img.info``."""
    result: dict = {
        "present": False,
        "text_keys": [],
        "text": {},
        "detected_editors": [],
        "ai_markers": [],
    }
    is_png = (img.format or "").upper() == "PNG" or data.startswith(
        b"\x89PNG\r\n\x1a\n"
    )
    if not is_png:
        return result

    text: dict[str, str] = {}
    for key, value in getattr(img, "info", {}).items():
        if key in _BINARY_INFO_KEYS:
            continue
        if isinstance(value, str):
            if _looks_like_text(value):
                text[str(key)] = value
        elif isinstance(value, bytes):
            decoded = value.decode("utf-8", errors="replace")
            if _looks_like_text(decoded):
                text[str(key)] = decoded

    if not text:
        return result

    result["present"] = True
    result["text_keys"] = list(text.keys())
    result["text"] = {key: value[:2000] for key, value in text.items()}

    joined = "\n".join(f"{key}: {value}" for key, value in text.items())
    result["detected_editors"] = _find_markers(joined, EDITOR_MARKERS)
    result["ai_markers"] = _find_markers(joined, AI_MARKERS)
    return result


def _scale_quant_table(base: tuple[int, ...], quality: int) -> tuple[int, ...]:
    """Построить таблицу квантования IJG для заданного качества."""
    quality = max(1, min(100, int(quality)))
    scale = 5000 / quality if quality < 50 else 200 - quality * 2
    return tuple(
        max(1, min(255, int((value * scale + 50) // 100))) for value in base
    )


def _estimate_table_quality(
    table: tuple[int, ...],
) -> tuple[int | None, float, str | None]:
    """Подобрать качество и базовую таблицу, минимизируя L1-ошибку."""
    if len(table) != 64:
        return None, float("inf"), None
    best_quality: int | None = None
    best_error = float("inf")
    best_kind: str | None = None
    for kind, base in (("luminance", _STD_LUMA_TABLE), ("chrominance", _STD_CHROMA_TABLE)):
        for quality in range(1, 101):
            candidate = _scale_quant_table(base, quality)
            error = float(
                sum(abs(int(actual) - expected) for actual, expected in zip(table, candidate))
            )
            if error < best_error:
                best_error = error
                best_quality = quality
                best_kind = kind
    return best_quality, best_error, best_kind


def _extract_jpeg_dqt(img: Image.Image) -> dict:
    """Проанализировать таблицы квантования JPEG (DQT)."""
    result: dict = {
        "available": False,
        "table_count": 0,
        "estimated_quality": None,
        "tables": {},
        "per_table": [],
        "fingerprint": None,
        "non_standard": False,
        "editor_hints": [],
    }
    quantization = getattr(img, "quantization", None)
    if not isinstance(quantization, dict) or not quantization:
        return result

    result["available"] = True
    result["table_count"] = len(quantization)
    tables: dict[str, list[int]] = {}
    per_table: list[dict] = []
    qualities: list[int] = []
    non_standard = False

    for table_id, raw_table in sorted(quantization.items(), key=lambda item: str(item[0])):
        try:
            table = tuple(int(value) for value in raw_table)
        except Exception:
            continue
        if not table:
            continue
        tables[str(table_id)] = list(table)
        quality, error, kind = _estimate_table_quality(table)
        normalized_error = error / max(len(table), 1)
        table_non_standard = normalized_error > 2.0
        # Слишком длинные/короткие таблицы заведомо нестандартны.
        if len(table) != 64:
            table_non_standard = True
        if quality is not None:
            qualities.append(quality)
        if table_non_standard:
            non_standard = True
        per_table.append(
            {
                "table_id": table_id,
                "quality": quality,
                "kind": kind,
                "mean_abs_error": float(normalized_error),
                "non_standard": bool(table_non_standard),
            }
        )

    estimated_quality = None
    if per_table:
        # Таблица 0 обычно яркостная; она даёт наиболее устойчивую оценку.
        luminance_entry = next(
            (entry for entry in per_table if entry.get("kind") == "luminance"),
            per_table[0],
        )
        estimated_quality = luminance_entry.get("quality")
    if qualities and max(qualities) - min(qualities) > 3:
        non_standard = True

    fingerprint = "standard_ijg" if not non_standard else "non_standard"
    editor_hints: list[str] = []
    if non_standard:
        editor_hints.append(
            "Таблицы квантования отличаются от стандартных IJG — возможен "
            "нестандартный кодировщик (например, Photoshop/GIMP или иной редактор)."
        )

    result.update(
        {
            "estimated_quality": estimated_quality,
            "tables": tables,
            "per_table": per_table,
            "fingerprint": fingerprint,
            "non_standard": bool(non_standard),
            "editor_hints": editor_hints,
        }
    )
    return result


def _extract_c2pa(data: bytes) -> dict:
    """Опционально прочитать C2PA-манифест, если установлена библиотека c2pa."""
    result: dict = {
        "available": False,
        "has_manifest": False,
        "claim_generator": None,
        "actions": [],
        "ai_generated": False,
        "validation_errors": [],
    }
    try:
        from c2pa import Reader  # type: ignore
    except ImportError:
        return result
    except Exception as exc:  # pragma: no cover - экзотические ошибки импорта
        result["validation_errors"].append(str(exc))
        return result

    result["available"] = True
    reader = None
    try:
        # API c2pa-python менялся между версиями: пробуем безопасные варианты.
        for factory in (
            lambda: Reader(io.BytesIO(data)),
            lambda: Reader(data),
        ):
            try:
                reader = factory()
                break
            except Exception:
                reader = None
        if reader is None:
            return result

        payload = None
        for method_name in ("json", "get_manifest", "manifest"):
            method = getattr(reader, method_name, None)
            if callable(method):
                try:
                    payload = method()
                    break
                except Exception:
                    payload = None
        if payload is None:
            return result

        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="replace")
        info = json.loads(payload) if isinstance(payload, str) else payload
        if not isinstance(info, dict):
            return result

        manifests = info.get("manifests") or {}
        active_id = info.get("active_manifest")
        manifest: dict | None = None
        if isinstance(manifests, dict):
            if active_id in manifests:
                manifest = manifests.get(active_id)
            elif manifests:
                manifest = next(iter(manifests.values()))
        elif isinstance(manifests, list) and manifests:
            manifest = manifests[0]

        if not manifest:
            return result

        result["has_manifest"] = True
        result["claim_generator"] = (
            manifest.get("claim_generator")
            or manifest.get("claim_generator_info")
            or info.get("claim_generator")
        )

        actions: list[object] = []
        ai_generated = False
        for assertion in manifest.get("assertions", []) or []:
            if not isinstance(assertion, dict):
                continue
            label = str(assertion.get("label", ""))
            assertion_data = assertion.get("data") or {}
            if label.endswith("actions") and isinstance(assertion_data, dict):
                actions.extend(assertion_data.get("actions") or [])
            if "trainedAlgorithmicMedia" in label or "ai" in label.lower():
                ai_generated = True
            if isinstance(assertion_data, dict):
                for action in assertion_data.get("actions", []) or []:
                    action_name = str(action).lower()
                    if "generated" in action_name and (
                        "ai" in action_name or "algorithmic" in action_name
                    ):
                        ai_generated = True

        serialized = json.dumps(info).lower()
        if any(
            marker in serialized
            for marker in (
                "trainedalgorithmicmedia",
                "com.openai",
                "firefly",
                "generative",
                "ai_generated",
            )
        ):
            ai_generated = True

        result["actions"] = actions
        result["ai_generated"] = bool(ai_generated)
    except Exception as exc:
        result["validation_errors"].append(str(exc))
    return result


def _extract_exiftool(data: bytes) -> dict:
    """Опционально обогатить результат данными exiftool (таймаут 5 секунд)."""
    result: dict = {
        "available": False,
        "software": None,
        "creator_tool": None,
        "create_date": None,
        "modify_date": None,
        "history_software_agent": None,
    }
    executable = shutil.which("exiftool")
    if not executable:
        return result

    result["available"] = True
    try:
        completed = subprocess.run(
            [executable, "-json", "-"],
            input=data,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout:
            return result
        records = json.loads(completed.stdout.decode("utf-8", errors="replace"))
        record = records[0] if isinstance(records, list) and records else {}
        if not isinstance(record, dict):
            return result
        result["software"] = record.get("Software")
        result["creator_tool"] = record.get("CreatorTool")
        result["create_date"] = record.get("CreateDate")
        result["modify_date"] = record.get("ModifyDate")
        result["history_software_agent"] = (
            record.get("HistorySoftwareAgent")
            or record.get("SoftwareAgent")
        )
    except Exception:
        # Любая ошибка exiftool не должна влиять на основной анализ.
        return result
    return result


def _empty_result(error: str | None = None) -> dict:
    """Сформировать полную пустую структуру результата."""
    result = {
        "exif": {},
        "has_exif": False,
        "software": None,
        "detected_editors": [],
        "dates": {
            "DateTimeOriginal": None,
            "DateTimeDigitized": None,
            "DateTime": None,
        },
        "date_anomaly": None,
        "thumbnail_check": {
            "has_thumbnail": False,
            "similarity": None,
            "mismatch": False,
            "thumbnail_image": None,
        },
        "xmp": {
            "present": False,
            "creator_tool": None,
            "create_date": None,
            "modify_date": None,
            "metadata_date": None,
            "document_id": None,
            "instance_id": None,
            "history": [],
            "detected_editors": [],
            "ai_markers": [],
        },
        "iptc": {"available": False, "tags": {}},
        "icc": {
            "present": False,
            "description": None,
            "suspicious_profile": False,
        },
        "png_chunks": {
            "present": False,
            "text_keys": [],
            "text": {},
            "detected_editors": [],
            "ai_markers": [],
        },
        "jpeg_dqt": {
            "available": False,
            "table_count": 0,
            "estimated_quality": None,
            "tables": {},
            "per_table": [],
            "fingerprint": None,
            "non_standard": False,
            "editor_hints": [],
        },
        "c2pa": {
            "available": False,
            "has_manifest": False,
            "claim_generator": None,
            "actions": [],
            "ai_generated": False,
            "validation_errors": [],
        },
        "exiftool": {
            "available": False,
            "software": None,
            "creator_tool": None,
            "create_date": None,
            "modify_date": None,
            "history_software_agent": None,
        },
        "all_detected_editors": [],
        "ai_generator_markers": [],
        "has_xmp_history": False,
        "metadata_summary": {},
    }
    if error:
        result["error"] = error
    return result


def _deduplicate(values: list[str]) -> list[str]:
    """Убрать дубликаты, сохранив порядок появления."""
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def extract_image_metadata(
    data: bytes, img: Image.Image | None = None
) -> dict:
    """Извлечь метаданные изображения и признаки редактирования.

    Аргументы:
        data: полные байты файла (нужны для поиска XMP и встроенной миниатюры).
        img: уже открытое изображение Pillow; если не передано, оно будет
            открыто из ``data``. Метаданные читаются до приведения к RGB.

    Возвращает словарь с EXIF, XMP, IPTC, ICC, PNG-чанками, таблицами JPEG,
    результатом проверки миниатюры, опциональными C2PA/exiftool и сводкой.
    """
    opened_here = img is None
    image = img
    if image is None:
        try:
            image = Image.open(io.BytesIO(data))
        except Exception as exc:
            return _empty_result(str(exc))

    try:
        exif_tags = _extract_exif(image)
        software_value = exif_tags.get("Software")
        software = (
            str(software_value)
            if software_value not in (None, "")
            else None
        )

        exif_text = " ".join(
            str(value) for value in exif_tags.values() if isinstance(value, str)
        )
        exif_editors = _find_markers(
            f"{software or ''} {exif_text}", EDITOR_MARKERS
        )

        thumbnail_check = _check_thumbnail(data, image)
        xmp = _extract_xmp(data, image)
        iptc = _extract_iptc(image)
        icc = _extract_icc(image)
        png_chunks = _extract_png_chunks(data, image)
        jpeg_dqt = _extract_jpeg_dqt(image)
        c2pa = _extract_c2pa(data)
        exiftool = _extract_exiftool(data)

        # Объединяем редакторов из всех источников.
        all_editors = _deduplicate(
            exif_editors
            + list(xmp.get("detected_editors") or [])
            + list(png_chunks.get("detected_editors") or [])
        )
        originating_program = (iptc.get("tags") or {}).get("OriginatingProgram")
        if originating_program:
            for editor in _find_markers(str(originating_program), EDITOR_MARKERS):
                if editor not in all_editors:
                    all_editors.append(editor)
        for field in (exiftool.get("software"), exiftool.get("creator_tool")):
            if field:
                for editor in _find_markers(str(field), EDITOR_MARKERS):
                    if editor not in all_editors:
                        all_editors.append(editor)

        # AI-маркеры из XMP, PNG-чанков и текстовых полей exiftool.
        ai_markers = _deduplicate(
            list(xmp.get("ai_markers") or [])
            + list(png_chunks.get("ai_markers") or [])
        )
        exiftool_text = " ".join(
            str(value)
            for value in exiftool.values()
            if isinstance(value, str)
        )
        for marker in _find_markers(exiftool_text, AI_MARKERS):
            if marker not in ai_markers:
                ai_markers.append(marker)

        dates = {
            "DateTimeOriginal": exif_tags.get("DateTimeOriginal"),
            "DateTimeDigitized": exif_tags.get("DateTimeDigitized"),
            "DateTime": exif_tags.get("DateTime"),
        }
        parsed_dates = {
            key: _parse_exif_date(value) for key, value in dates.items()
        }
        date_anomaly = None
        captured = parsed_dates.get("DateTimeOriginal")
        modified = parsed_dates.get("DateTime")
        if captured and modified:
            delta = (modified - captured).total_seconds()
            if modified < captured:
                date_anomaly = {
                    "reason": "modification_before_capture",
                    "delta_seconds": delta,
                    "DateTimeOriginal": captured.isoformat(),
                    "DateTime": modified.isoformat(),
                }
            elif all_editors and abs(delta) <= 120:
                date_anomaly = {
                    "reason": "suspicious_editor_gap",
                    "delta_seconds": delta,
                    "DateTimeOriginal": captured.isoformat(),
                    "DateTime": modified.isoformat(),
                    "editors": list(all_editors),
                }

        history = list(xmp.get("history") or [])
        image_format = (
            (getattr(image, "format", None) or "").upper() or None
        )

        metadata_summary = {
            "format": image_format,
            "has_exif": bool(exif_tags),
            "software": software,
            "editors": list(all_editors),
            "ai_markers": list(ai_markers),
            "has_xmp": bool(xmp.get("present")),
            "xmp_history_events": len(history),
            "has_iptc": bool(iptc.get("available")),
            "has_icc": bool(icc.get("present")),
            "has_thumbnail": bool(thumbnail_check.get("has_thumbnail")),
            "thumbnail_mismatch": bool(thumbnail_check.get("mismatch")),
            "jpeg_quality": jpeg_dqt.get("estimated_quality"),
            "c2pa": bool(c2pa.get("has_manifest")),
            "exiftool": bool(exiftool.get("available")),
        }

        return {
            "exif": exif_tags,
            "has_exif": bool(exif_tags),
            "software": software,
            "detected_editors": exif_editors,
            "dates": dates,
            "date_anomaly": date_anomaly,
            "thumbnail_check": thumbnail_check,
            "xmp": xmp,
            "iptc": iptc,
            "icc": icc,
            "png_chunks": png_chunks,
            "jpeg_dqt": jpeg_dqt,
            "c2pa": c2pa,
            "exiftool": exiftool,
            "all_detected_editors": all_editors,
            "ai_generator_markers": ai_markers,
            "has_xmp_history": bool(history),
            "metadata_summary": metadata_summary,
        }
    finally:
        if opened_here and image is not None:
            try:
                image.close()
            except Exception:
                pass
