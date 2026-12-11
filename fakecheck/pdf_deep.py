"""Углублённый универсальный анализ PDF-документов.

Модуль дополняет базовый :mod:`fakecheck.pdf_forensics` независимыми
проверками, которые не требуют сравнения ревизий:

* XMP-метаданные и их расхождения с ``/Info``;
* визуальные перекрытия текста (whiteout), скрытый текст и аннотации;
* цифровые подписи и изменение файла после подписания;
* профиль документа (скан, OCR-гибрид, цифровой оригинал);
* извлечение встроенных изображений и их криминалистический анализ.

Все тяжёлые зависимости (``pikepdf``, ``PyMuPDF``) импортируются внутри
функции анализа, чтобы модуль можно было безопасно подключать к пакету и
чтобы ошибки на повреждённых файлах перехватывались вызывающей стороной.
"""

from __future__ import annotations

import hashlib
import inspect
import io
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Iterable

from .pdf_forensics import parse_pdf_date

# Поля XMP, которые извлекаются через pikepdf и попадают в результат.
_XMP_FIELDS: tuple[str, ...] = (
    "pdf:Producer",
    "xmp:CreatorTool",
    "xmp:CreateDate",
    "xmp:ModifyDate",
    "xmp:MetadataDate",
    "xmpMM:DocumentID",
    "xmpMM:InstanceID",
)

# Пространства имён XMP, используемые как резервный парсер raw XML.
_XMP_NAMESPACES: dict[str, str] = {
    "pdf": "http://ns.adobe.com/pdf/1.3/",
    "xmp": "http://ns.adobe.com/xap/1.0/",
    "xmpMM": "http://ns.adobe.com/xap/1.0/mm/",
}

# Типы аннотаций, которые могут скрывать или изменять содержимое.
_SUSPICIOUS_ANNOTATION_TYPES: frozenset[str] = frozenset(
    {"FreeText", "Stamp", "Ink", "Redact", "Square", "Polygon"}
)

# pdfid-подобные активные элементы, наличие которых повышает риск.
_ACTIVE_ELEMENT_TOKENS: tuple[str, ...] = (
    "JavaScript",
    "JS",
    "OpenAction",
    "AA",
    "Launch",
    "EmbeddedFile",
    "RichMedia",
    "XFA",
)

# Минимальные размеры изображения, ниже которых считаем его иконкой.
_MIN_IMAGE_SIDE = 64


# ---------------------------------------------------------------------------
# Общие вспомогательные функции
# ---------------------------------------------------------------------------


def _as_text(value: object) -> str | None:
    """Привести значение метаданных к непустой строке."""
    if value is None:
        return None
    try:
        text = str(value).strip()
    except Exception:
        return None
    return text or None


def _normalized_text(value: object) -> str | None:
    """Нормализовать пробелы, чтобы не ловить косметические различия."""
    text = _as_text(value)
    if text is None:
        return None
    return re.sub(r"\s+", " ", text).strip()


def _parse_flexible_date(value: object) -> datetime | None:
    """Разобрать PDF-дату или ISO-8601 (формат XMP) в UTC."""
    text = _as_text(value)
    if text is None:
        return None

    parsed = parse_pdf_date(text)
    if parsed is not None:
        return parsed

    candidate = text.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"

    try:
        parsed_iso = datetime.fromisoformat(candidate)
    except Exception:
        return None

    if parsed_iso.tzinfo is None:
        return parsed_iso.replace(tzinfo=timezone.utc)
    try:
        return parsed_iso.astimezone(timezone.utc)
    except Exception:
        return None


def _pdf_dates_equal(left: object, right: object, tolerance_seconds: float = 60.0) -> bool:
    """Сравнить две даты с допуском или как обычный текст.

    Поддерживаются как классические PDF-даты (``D:...``), так и ISO-8601
    из XMP. Это важно: нормальные генераторы часто пишут одно и то же
    время в двух разных форматах, и такие файлы не должны давать
    расхождение.
    """
    left_dt = _parse_flexible_date(left)
    right_dt = _parse_flexible_date(right)
    if left_dt is not None and right_dt is not None:
        return abs((left_dt - right_dt).total_seconds()) <= tolerance_seconds
    return _normalized_text(left) == _normalized_text(right)


def _referenced_object(value: object) -> object:
    """Развернуть косвенную ссылку pikepdf, если она есть."""
    getter = getattr(value, "get_object", None)
    if callable(getter):
        try:
            return getter()
        except Exception:
            return value
    return value


# ---------------------------------------------------------------------------
# XMP и метаданные
# ---------------------------------------------------------------------------


def _local_name(tag: object) -> str:
    """Вернуть локальное имя XML-тега или атрибута без пространства имён."""
    text = str(tag)
    return text.rsplit("}", 1)[-1]


def _read_xmp_stream(pdf: object) -> bytes | None:
    """Прочитать сырой XMP-поток из ``/Metadata``."""
    try:
        metadata_ref = pdf.Root.get("/Metadata")  # type: ignore[attr-defined]
    except Exception:
        return None
    if metadata_ref is None:
        return None

    metadata = _referenced_object(metadata_ref)

    for method in ("read_bytes", "read_raw_bytes"):
        reader = getattr(metadata, method, None)
        if callable(reader):
            try:
                raw = reader()
            except Exception:
                continue
            if isinstance(raw, (bytes, bytearray)):
                return bytes(raw)

    try:
        raw = bytes(metadata)  # type: ignore[arg-type]
        if raw:
            return raw
    except Exception:
        pass
    return None


def _parse_xmp_history(raw: bytes | None) -> list[dict[str, str]]:
    """Разобрать события ``xmpMM:History`` из сырого XMP XML."""
    if not raw:
        return []

    try:
        root = ET.fromstring(raw.lstrip(b"\xef\xbb\xbf \t\r\n"))
    except Exception:
        return []

    histories: list[ET.Element] = []
    for element in root.iter():
        if _local_name(element.tag) == "History":
            histories.append(element)

    events: list[dict[str, str]] = []
    for history in histories:
        for item in history.iter():
            if _local_name(item.tag).lower() != "li":
                continue
            event: dict[str, str] = {}
            # Некоторые генераторы пишут поля события атрибутами.
            for key, value in item.attrib.items():
                name = _local_name(key)
                if value and value.strip():
                    event[name] = value.strip()
            # Другие - вложенными элементами stEvt:*.
            for child in item.iter():
                if child is item:
                    continue
                name = _local_name(child.tag)
                text = (child.text or "").strip()
                if text and name not in event:
                    event[name] = text
            if event:
                events.append(event)
    return events


def _raw_xmp_field(raw: bytes | None, namespace: str, name: str) -> str | None:
    """Достать поле XMP из raw XML (резервный путь)."""
    if not raw:
        return None
    try:
        root = ET.fromstring(raw.lstrip(b"\xef\xbb\xbf \t\r\n"))
    except Exception:
        return None

    qualified = f"{{{namespace}}}{name}"
    for element in root.iter():
        if element.tag == qualified:
            text = (element.text or "").strip()
            if text:
                return text
        attribute = element.get(qualified)
        if attribute and attribute.strip():
            return attribute.strip()
    return None


def _extract_xmp(pdf: object) -> dict[str, Any]:
    """Извлечь XMP-поля и историю редактирования."""
    fields: dict[str, str | None] = {key: None for key in _XMP_FIELDS}

    metadata = None
    try:
        metadata = pdf.open_metadata()  # type: ignore[attr-defined]
    except Exception:
        metadata = None

    if metadata is not None:
        for key in _XMP_FIELDS:
            try:
                value = metadata.get(key)
            except Exception:
                value = None
            fields[key] = _as_text(value)

    raw = _read_xmp_stream(pdf)

    # Если pikepdf не смог разобрать какое-то поле, пробуем raw XML.
    if raw:
        for key in _XMP_FIELDS:
            if fields.get(key):
                continue
            prefix, _, local = key.partition(":")
            namespace = _XMP_NAMESPACES.get(prefix)
            if namespace:
                fields[key] = _raw_xmp_field(raw, namespace, local)

    history = _parse_xmp_history(raw)
    return {"fields": fields, "history": history, "raw": raw}


def _extract_info_metadata(pdf: object) -> dict[str, str | None]:
    """Прочитать классический словарь ``/Info``."""
    try:
        raw = dict(pdf.docinfo)  # type: ignore[attr-defined]
    except Exception:
        raw = {}

    keys = ("Producer", "Creator", "CreationDate", "ModDate")

    def _lookup(name: str) -> str | None:
        for candidate in (f"/{name}", name):
            try:
                if candidate in raw:
                    return _as_text(raw[candidate])
            except Exception:
                continue
        return None

    return {key: _lookup(key) for key in keys}


def _compare_info_and_xmp(
    info: dict[str, str | None],
    xmp_fields: dict[str, str | None],
) -> list[dict[str, str | None]]:
    """Найти расхождения между ``/Info`` и XMP.

    Сравниваются только поля, присутствующие в обоих источниках: так
    обычные генераторы, заполняющие лишь одну форму метаданных, не дают
    ложных срабатываний.
    """
    pairs = (
        ("Producer", "pdf:Producer", False),
        ("Creator", "xmp:CreatorTool", False),
        ("CreationDate", "xmp:CreateDate", True),
        ("ModDate", "xmp:ModifyDate", True),
    )

    mismatches: list[dict[str, str | None]] = []
    for info_key, xmp_key, is_date in pairs:
        info_value = _as_text(info.get(info_key))
        xmp_value = _as_text(xmp_fields.get(xmp_key))
        if not info_value or not xmp_value:
            continue

        if is_date:
            equal = _pdf_dates_equal(info_value, xmp_value)
            reason = "date_mismatch"
        else:
            equal = _normalized_text(info_value) == _normalized_text(xmp_value)
            reason = "value_mismatch"

        if not equal:
            mismatches.append(
                {
                    "field": info_key,
                    "info": info_value,
                    "xmp": xmp_value,
                    "reason": reason,
                }
            )
    return mismatches


# ---------------------------------------------------------------------------
# Геометрия для визуального анализа
# ---------------------------------------------------------------------------


def _rect_tuple(rect: object) -> tuple[float, float, float, float] | None:
    """Привести PyMuPDF Rect / последовательность к нормализованному кортежу."""
    if rect is None:
        return None

    if all(hasattr(rect, attr) for attr in ("x0", "y0", "x1", "y1")):
        try:
            values = (
                float(getattr(rect, "x0")),
                float(getattr(rect, "y0")),
                float(getattr(rect, "x1")),
                float(getattr(rect, "y1")),
            )
        except Exception:
            return None
    else:
        try:
            x0, y0, x1, y1 = rect  # type: ignore[misc]
            values = (float(x0), float(y0), float(x1), float(y1))
        except Exception:
            return None

    x0, y0, x1, y1 = values
    if x1 < x0:
        x0, x1 = x1, x0
    if y1 < y0:
        y0, y1 = y1, y0
    return (x0, y0, x1, y1)


def _rect_area(rect: tuple[float, float, float, float]) -> float:
    """Площадь прямоугольника."""
    return max(0.0, rect[2] - rect[0]) * max(0.0, rect[3] - rect[1])


def _intersection(
    left: tuple[float, float, float, float],
    right: tuple[float, float, float, float],
) -> tuple[float, float, float, float] | None:
    """Пересечение двух прямоугольников или ``None``."""
    x0 = max(left[0], right[0])
    y0 = max(left[1], right[1])
    x1 = min(left[2], right[2])
    y1 = min(left[3], right[3])
    if x1 <= x0 or y1 <= y0:
        return None
    return (x0, y0, x1, y1)


def _rect_distance(
    left: tuple[float, float, float, float],
    right: tuple[float, float, float, float],
) -> float:
    """Расстояние между прямоугольниками (0, если они пересекаются)."""
    dx = max(left[0] - right[2], right[0] - left[2], 0.0)
    dy = max(left[1] - right[3], right[1] - left[3], 0.0)
    return (dx * dx + dy * dy) ** 0.5


def _page_spans(page: object) -> list[dict[str, Any]]:
    """Собрать текстовые спаны страницы с геометрией и цветом."""
    try:
        data = page.get_text("dict")  # type: ignore[attr-defined]
    except Exception:
        return []

    spans: list[dict[str, Any]] = []
    for block in data.get("blocks", []):
        if block.get("type", 0) != 0:
            continue
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                text = span.get("text") or ""
                rect = _rect_tuple(span.get("bbox"))
                if rect is None:
                    continue
                spans.append(
                    {
                        "text": text,
                        "rect": rect,
                        "color": span.get("color"),
                        "alpha": span.get("alpha", 255),
                        "flags": span.get("flags", 0),
                        "size": span.get("size"),
                    }
                )
    return spans


def _page_image_coverage(page: object) -> float:
    """Доля площади страницы, покрытая наибольшим изображением."""
    page_rect = _rect_tuple(getattr(page, "rect", None))
    if page_rect is None:
        return 0.0
    page_area = _rect_area(page_rect)
    if page_area <= 0:
        return 0.0

    max_coverage = 0.0

    try:
        image_infos = page.get_image_info()  # type: ignore[attr-defined]
    except Exception:
        image_infos = []

    for info in image_infos or []:
        rect = _rect_tuple(info.get("bbox") if isinstance(info, dict) else None)
        if rect is not None:
            max_coverage = max(max_coverage, _rect_area(rect) / page_area)

    if max_coverage <= 0.0:
        try:
            images = page.get_images(full=True)  # type: ignore[attr-defined]
        except Exception:
            images = []
        for image in images or []:
            try:
                xref = int(image[0])
            except Exception:
                continue
            try:
                rects = page.get_image_rects(xref)  # type: ignore[attr-defined]
            except Exception:
                rects = []
            for raw_rect in rects or []:
                rect = _rect_tuple(raw_rect)
                if rect is not None:
                    max_coverage = max(max_coverage, _rect_area(rect) / page_area)

    return min(1.0, max_coverage)


# ---------------------------------------------------------------------------
# Визуальные и структурные проверки
# ---------------------------------------------------------------------------


def _detect_whiteout_overlays(doc: object, max_pages: int = 20) -> list[dict[str, Any]]:
    """Найти непрозрачные светлые прямоугольники поверх существующего текста."""
    overlays: list[dict[str, Any]] = []

    try:
        page_count = len(doc)  # type: ignore[arg-type]
    except Exception:
        return overlays

    for page_index in range(min(page_count, max_pages)):
        try:
            page = doc[page_index]  # type: ignore[index]
        except Exception:
            continue

        page_rect = _rect_tuple(getattr(page, "rect", None))
        if page_rect is None:
            continue
        page_area = _rect_area(page_rect)
        if page_area <= 0:
            continue

        spans = _page_spans(page)
        try:
            drawings = page.get_drawings()  # type: ignore[attr-defined]
        except Exception:
            drawings = []

        for drawing in drawings or []:
            fill = drawing.get("fill")
            if fill is None:
                continue
            try:
                rgb = tuple(float(channel) for channel in fill)
            except Exception:
                continue
            if len(rgb) < 3 or not all(channel > 0.90 for channel in rgb[:3]):
                continue

            rect = _rect_tuple(drawing.get("rect"))
            if rect is None:
                continue
            width = rect[2] - rect[0]
            height = rect[3] - rect[1]
            if width < 10 or height < 8:
                continue

            area = _rect_area(rect)
            # Фоновая заливка всей страницы не является whiteout.
            if area <= 0 or area >= page_area * 0.50:
                continue

            fill_opacity = drawing.get("fill_opacity")
            stroke_opacity = drawing.get("opacity")
            opacity_value = (
                fill_opacity
                if fill_opacity is not None
                else (stroke_opacity if stroke_opacity is not None else 1.0)
            )
            try:
                opacity = float(opacity_value)
            except Exception:
                opacity = 1.0
            if opacity <= 0.80:
                continue

            covered: list[tuple[int, dict[str, Any]]] = []
            for span_index, span in enumerate(spans):
                overlap = _intersection(rect, span["rect"])
                if overlap is None:
                    continue
                span_area = _rect_area(span["rect"])
                if span_area <= 0:
                    continue
                if _rect_area(overlap) / span_area > 0.30:
                    covered.append((span_index, span))

            if not covered:
                continue

            covered_indexes = {index for index, _ in covered}
            covered_texts = {
                text
                for text in (
                    _normalized_text(span.get("text")) for _, span in covered
                )
                if text
            }

            # Подтверждение: рядом/внутри есть другой текст или под
            # прямоугольником скрыто несколько разных спанов.
            confirmed = len(covered_indexes) > 1
            if not confirmed:
                for span_index, span in enumerate(spans):
                    if span_index in covered_indexes:
                        continue
                    overlap = _intersection(rect, span["rect"])
                    span_area = _rect_area(span["rect"])
                    inside = (
                        overlap is not None
                        and span_area > 0
                        and _rect_area(overlap) / span_area > 0.10
                    )
                    if inside:
                        confirmed = True
                        break
                    nearby = _rect_distance(rect, span["rect"]) <= 25.0
                    if nearby:
                        nearby_text = _normalized_text(span.get("text"))
                        if nearby_text and nearby_text not in covered_texts:
                            confirmed = True
                            break

            if not confirmed:
                continue

            text_parts: list[str] = []
            for _, span in covered:
                text = _normalized_text(span.get("text"))
                if text and text not in text_parts:
                    text_parts.append(text)

            overlays.append(
                {
                    "page": page_index + 1,
                    "rect": [round(value, 2) for value in rect],
                    "covered_text": " | ".join(text_parts),
                    "fill": [round(channel, 3) for channel in rgb[:3]],
                    "fill_opacity": round(opacity, 3),
                    "area_ratio": round(area / page_area, 4),
                }
            )

    return overlays


def _is_white_color(color: object) -> bool:
    """Проверить, что цвет текста белый (int RGB или кортеж каналов)."""
    if isinstance(color, int):
        return (color & 0xFFFFFF) == 0xFFFFFF
    if isinstance(color, (tuple, list)) and len(color) >= 3:
        try:
            channels = [float(channel) for channel in color[:3]]
        except Exception:
            return False
        if all(channel <= 1.0 for channel in channels):
            return all(channel >= 0.99 for channel in channels)
        return all(channel >= 250.0 for channel in channels)
    return False


def _detect_hidden_text(doc: object) -> list[dict[str, Any]]:
    """Найти белый или полностью прозрачный текст вне страниц-сканов."""
    hidden: list[dict[str, Any]] = []

    try:
        page_count = len(doc)  # type: ignore[arg-type]
    except Exception:
        return hidden

    for page_index in range(page_count):
        try:
            page = doc[page_index]  # type: ignore[index]
        except Exception:
            continue

        # На странице-скане текстовый слой обычно создан OCR; белый цвет
        # там не является признаком сокрытия.
        if _page_image_coverage(page) >= 0.70:
            continue

        for span in _page_spans(page):
            text = _normalized_text(span.get("text"))
            if not text:
                continue

            color = span.get("color")
            alpha = span.get("alpha", 255)

            is_white = _is_white_color(color)

            is_transparent = False
            try:
                is_transparent = int(alpha) == 0
            except Exception:
                is_transparent = False

            if not (is_white or is_transparent):
                continue

            hidden.append(
                {
                    "page": page_index + 1,
                    "text": text,
                    "bbox": [round(value, 2) for value in span["rect"]],
                    "color": f"0x{color:06X}" if isinstance(color, int) else None,
                    "reason": "white_text" if is_white else "transparent_text",
                }
            )

    return hidden


def _collect_annotations(doc: object) -> list[dict[str, Any]]:
    """Собрать подозрительные аннотации, игнорируя безопасные ссылки."""
    annotations: list[dict[str, Any]] = []

    try:
        page_count = len(doc)  # type: ignore[arg-type]
    except Exception:
        return annotations

    for page_index in range(page_count):
        try:
            page = doc[page_index]  # type: ignore[index]
            page_annots = page.annots()  # type: ignore[attr-defined]
        except Exception:
            continue

        if not page_annots:
            continue

        for annot in page_annots:
            if annot is None:
                continue

            try:
                annot_type = annot.type
            except Exception:
                continue

            if isinstance(annot_type, (tuple, list)) and len(annot_type) > 1:
                type_name = str(annot_type[1])
            else:
                type_name = str(annot_type)
            type_name = type_name.lstrip("/")

            if type_name not in _SUSPICIOUS_ANNOTATION_TYPES:
                # /Link и прочие штатные аннотации пропускаем.
                continue

            try:
                info = annot.info or {}
            except Exception:
                info = {}

            rect = _rect_tuple(getattr(annot, "rect", None))

            annotations.append(
                {
                    "page": page_index + 1,
                    "type": type_name,
                    "content": _as_text(info.get("content")),
                    "author": _as_text(info.get("title")),
                    "mod_date": _as_text(info.get("modDate")),
                    "rect": [round(value, 2) for value in rect] if rect else None,
                }
            )

    return annotations


def _collect_ocg_layers(doc: object) -> list[dict[str, Any]]:
    """Получить список необязательных слоёв (OCG)."""
    try:
        ocgs = doc.get_ocgs()  # type: ignore[attr-defined]
    except Exception:
        return []
    if not ocgs:
        return []

    layers: list[dict[str, Any]] = []
    for xref, info in ocgs.items():
        try:
            xref_int = int(xref)
        except Exception:
            continue
        if isinstance(info, dict):
            layers.append(
                {
                    "xref": xref_int,
                    "name": _as_text(info.get("name")),
                    "on": bool(info.get("on", True)),
                    "usage": _as_text(info.get("usage")),
                }
            )
        else:
            layers.append({"xref": xref_int, "name": _as_text(info), "on": True, "usage": None})
    return layers


def _count_active_elements(data: bytes, doc: object) -> dict[str, int]:
    """Посчитать pdfid-подобные активные элементы в сырых байтах."""
    counts: dict[str, int] = {}
    for token in _ACTIVE_ELEMENT_TOKENS:
        pattern = re.compile(rb"/" + re.escape(token.encode("latin-1")) + rb"(?![A-Za-z0-9])")
        counts[f"/{token}"] = len(pattern.findall(data))

    # Имена встроенных файлов могут быть закодированы в объектах, которые
    # не видны при простом поиске по байтам.
    try:
        embedded_names = doc.embfile_names()  # type: ignore[attr-defined]
    except Exception:
        embedded_names = []
    if embedded_names:
        counts["/EmbeddedFile"] = max(counts.get("/EmbeddedFile", 0), len(embedded_names))

    return counts


# ---------------------------------------------------------------------------
# Цифровые подписи
# ---------------------------------------------------------------------------


class _SignatureCollection(list):
    """Список подписей с доступом к сводке как у словаря.

    Это позволяет использовать результат и как последовательность подписей
    (``len``, итерация, ``[0]``), и как секцию анализа
    (``["signatures"]``, ``["post_signature_modification"]``).
    """

    def __init__(self, items: Iterable[dict[str, Any]], post_signature_modification: bool) -> None:
        super().__init__(items)
        self.post_signature_modification = bool(post_signature_modification)

    def __getitem__(self, key: object) -> Any:  # type: ignore[override]
        if isinstance(key, str):
            if key == "signatures":
                return list(self)
            if key == "count":
                return len(self)
            if key == "post_signature_modification":
                return self.post_signature_modification
            raise KeyError(key)
        return super().__getitem__(key)  # type: ignore[arg-type]

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def keys(self) -> tuple[str, ...]:
        return ("signatures", "count", "post_signature_modification")

    def items(self) -> Iterable[tuple[str, Any]]:
        for key in self.keys():
            yield key, self[key]


def _signature_details(name: str, signature: object, data: bytes) -> dict[str, Any]:
    """Извлечь поля одной подписи и проверить покрытие файла."""

    def _get(key: str) -> object:
        try:
            return signature.get(key)  # type: ignore[attr-defined]
        except Exception:
            return None

    byte_range: list[int] = []
    raw_byte_range = _get("/ByteRange")
    if raw_byte_range is not None:
        try:
            byte_range = [int(value) for value in raw_byte_range]  # type: ignore[union-attr]
        except Exception:
            byte_range = []

    covers_whole_file = False
    if len(byte_range) >= 4:
        offset = byte_range[-2]
        length = byte_range[-1]
        covers_whole_file = (offset + length) >= (len(data) - 16)

    return {
        "name": name or None,
        "date": _as_text(_get("/M")),
        "reason": _as_text(_get("/Reason")),
        "subfilter": _as_text(_get("/SubFilter")),
        "byte_range": byte_range,
        "covers_whole_file": covers_whole_file,
    }


def _collect_signatures(pdf: object, data: bytes) -> _SignatureCollection:
    """Найти подписи в ``/AcroForm`` и оценить модификацию после подписания."""
    signatures: list[dict[str, Any]] = []

    try:
        acro_form = pdf.Root.get("/AcroForm")  # type: ignore[attr-defined]
    except Exception:
        acro_form = None

    if acro_form is None:
        return _SignatureCollection(signatures, False)

    acro_form = _referenced_object(acro_form)
    try:
        fields = acro_form.get("/Fields")  # type: ignore[attr-defined]
    except Exception:
        fields = None

    def _walk(field: object, inherited_name: str, inherited_type: str | None = None) -> None:
        if field is None:
            return
        field = _referenced_object(field)

        try:
            raw_title = field.get("/T")  # type: ignore[attr-defined]
        except Exception:
            raw_title = None
        title = _as_text(raw_title)
        if title:
            name = f"{inherited_name}.{title}" if inherited_name else title
        else:
            name = inherited_name

        try:
            field_type = field.get("/FT")  # type: ignore[attr-defined]
        except Exception:
            field_type = None
        effective_type = str(field_type) if field_type is not None else inherited_type

        if effective_type == "/Sig":
            try:
                value = field.get("/V")  # type: ignore[attr-defined]
            except Exception:
                value = None
            if value is not None:
                signatures.append(_signature_details(name, _referenced_object(value), data))

        try:
            kids = field.get("/Kids")  # type: ignore[attr-defined]
        except Exception:
            kids = None
        if kids is not None:
            try:
                kid_items = list(kids)
            except Exception:
                kid_items = []
            for kid in kid_items:
                _walk(kid, name, effective_type)

    try:
        field_items = list(fields) if fields is not None else []
    except Exception:
        field_items = []

    # Если /Fields ошибочно задан словарём, а не массивом.
    if field_items and all(isinstance(item, str) for item in field_items):
        field_items = [fields]

    for field in field_items:
        _walk(field, "")

    post_signature_modification = False
    for signature in signatures:
        byte_range = signature.get("byte_range") or []
        if len(byte_range) < 4 or signature.get("covers_whole_file"):
            continue
        offset = int(byte_range[-2])
        length = int(byte_range[-1])
        if len(data) - (offset + length) > 64:
            post_signature_modification = True
            break

    return _SignatureCollection(signatures, post_signature_modification)


# ---------------------------------------------------------------------------
# Профиль документа и встроенные изображения
# ---------------------------------------------------------------------------


def _classify_document(doc: object) -> str:
    """Определить профиль: скан, OCR-гибрид или цифровой оригинал."""
    try:
        page_count = len(doc)  # type: ignore[arg-type]
    except Exception:
        page_count = 0
    if page_count <= 0:
        return "digital_native_pdf"

    image_pages = 0
    image_pages_with_text = 0

    for page_index in range(page_count):
        try:
            page = doc[page_index]  # type: ignore[index]
        except Exception:
            continue
        coverage = _page_image_coverage(page)
        if coverage < 0.70:
            continue

        image_pages += 1
        try:
            text = page.get_text("text") or ""  # type: ignore[attr-defined]
        except Exception:
            text = ""
        if len(text.strip()) >= 20:
            image_pages_with_text += 1

    if image_pages == 0:
        return "digital_native_pdf"

    image_ratio = image_pages / page_count
    if image_ratio < 0.50:
        return "digital_native_pdf"

    if image_pages_with_text / image_pages >= 0.50:
        return "hybrid_ocr_pdf"
    return "scanned_image_pdf"


def _call_analyze_image(
    analyze_image: Any,
    image_bytes: bytes,
    image_name: str,
    run_ai: bool,
) -> dict[str, Any]:
    """Вызвать analyze_image, поддерживая старую и новую сигнатуры."""
    try:
        parameters = inspect.signature(analyze_image).parameters
    except Exception:
        parameters = {}

    accepts_run_ai = "run_ai" in parameters or any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    )
    if accepts_run_ai:
        return analyze_image(image_bytes, image_name, run_ai=run_ai)
    return analyze_image(image_bytes, image_name)


def _safe_image_name(filename: str, page: int, xref: int | None, extension: str) -> str:
    """Собрать понятное имя извлечённого изображения."""
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", filename.rsplit(".", 1)[0]).strip("._")
    if not base:
        base = "document"
    suffix = f"x{xref}" if xref is not None else "rendered"
    return f"{base}_p{page}_{suffix}.{extension or 'bin'}"


def _extract_embedded_images(
    doc: object,
    data: bytes,
    filename: str,
    document_profile: str,
    *,
    run_ai: bool,
    max_embedded_images: int,
    max_scan_pages: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Извлечь уникальные изображения и прогнать их через image forensics."""
    candidates: list[dict[str, Any]] = []
    seen_xrefs: set[int] = set()

    try:
        page_count = len(doc)  # type: ignore[arg-type]
    except Exception:
        page_count = 0

    for page_index in range(page_count):
        try:
            page = doc[page_index]  # type: ignore[index]
            page_images = page.get_images(full=True)  # type: ignore[attr-defined]
        except Exception:
            continue

        for image_info in page_images or []:
            try:
                xref = int(image_info[0])
            except Exception:
                continue
            if xref <= 0 or xref in seen_xrefs:
                continue
            seen_xrefs.add(xref)

            try:
                extracted = doc.extract_image(xref)  # type: ignore[attr-defined]
            except Exception:
                continue
            if not isinstance(extracted, dict):
                continue

            image_bytes = extracted.get("image")
            if not isinstance(image_bytes, (bytes, bytearray)) or not image_bytes:
                continue

            width = int(extracted.get("width") or 0)
            height = int(extracted.get("height") or 0)
            if width < _MIN_IMAGE_SIDE or height < _MIN_IMAGE_SIDE:
                continue

            candidates.append(
                {
                    "bytes": bytes(image_bytes),
                    "width": width,
                    "height": height,
                    "ext": str(extracted.get("ext") or "bin"),
                    "page": page_index + 1,
                    "xref": xref,
                    "source": "embedded",
                }
            )

    # Дедупликация по SHA-256: одна и та же картинка может встречаться
    # несколько раз на разных страницах.
    unique: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for candidate in candidates:
        digest = hashlib.sha256(candidate["bytes"]).hexdigest()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        candidate["sha256"] = digest
        unique.append(candidate)

    unique.sort(key=lambda item: item["width"] * item["height"], reverse=True)
    if max_embedded_images >= 0:
        unique = unique[:max_embedded_images]

    # Для чистых сканов без извлекаемых XObject рендерим страницы сами.
    if (
        not unique
        and document_profile == "scanned_image_pdf"
        and max_scan_pages > 0
        and max_embedded_images > 0
    ):
        from .visual_diff import render_pdf_page

        pages_to_render = min(page_count, max_scan_pages, max_embedded_images)
        for page_index in range(pages_to_render):
            try:
                rendered = render_pdf_page(data, page_index=page_index, scale=2.0)
                buffer = io.BytesIO()
                rendered.save(buffer, format="PNG")
                image_bytes = buffer.getvalue()
                width, height = rendered.size
            except Exception:
                continue

            if width < _MIN_IMAGE_SIDE or height < _MIN_IMAGE_SIDE:
                continue

            unique.append(
                {
                    "bytes": image_bytes,
                    "width": int(width),
                    "height": int(height),
                    "ext": "png",
                    "page": page_index + 1,
                    "xref": None,
                    "source": "rendered_page",
                    "sha256": hashlib.sha256(image_bytes).hexdigest(),
                }
            )

    # Импортируем тяжёлые модули только при наличии изображений и строго
    # внутри функции, чтобы не создавать циклических зависимостей.
    from .image_forensics import analyze_image
    from .scoring import evaluate_image_risk

    analyzed_images: list[dict[str, Any]] = []
    for index, candidate in enumerate(unique, start=1):
        image_name = _safe_image_name(
            filename,
            candidate["page"],
            candidate.get("xref"),
            candidate.get("ext") or "bin",
        )
        try:
            analysis = _call_analyze_image(
                analyze_image, candidate["bytes"], image_name, run_ai
            )
            assessment = evaluate_image_risk(analysis)
            risk_score = int(assessment.score)
            verdict_level = str(assessment.verdict_level)
            findings_summary = [finding.code for finding in assessment.findings]
            tampered = risk_score >= 30 and bool(findings_summary)
            risk_summary = str(assessment.summary)
        except Exception as exc:  # pragma: no cover - защита от битых картинок
            analysis = {"error": f"{type(exc).__name__}: {exc}"}
            risk_score = 0
            verdict_level = "low"
            findings_summary = []
            tampered = False
            risk_summary = "Анализ изображения не выполнен."

        analyzed_images.append(
            {
                "id": f"img_{index}",
                "page": candidate["page"],
                "xref": candidate.get("xref"),
                "source": candidate["source"],
                "filename": image_name,
                "width": int(candidate["width"]),
                "height": int(candidate["height"]),
                "ext": candidate["ext"],
                "sha256": candidate["sha256"],
                "analysis": analysis,
                "risk_score": risk_score,
                "verdict_level": verdict_level,
                "findings_summary": findings_summary,
                "risk_summary": risk_summary,
                "tampered": tampered,
            }
        )

    flagged_items = [item["id"] for item in analyzed_images if item["tampered"]]
    summary = {
        "total_analyzed": len(analyzed_images),
        "tampered_count": len(flagged_items),
        "max_risk_score": max(
            (int(item["risk_score"]) for item in analyzed_images), default=0
        ),
        "flagged_items": flagged_items,
    }
    return analyzed_images, summary


# ---------------------------------------------------------------------------
# Публичная точка входа
# ---------------------------------------------------------------------------


def analyze_pdf_deep(
    data: bytes,
    filename: str = "document.pdf",
    *,
    run_ai: bool = False,
    max_embedded_images: int = 8,
    max_scan_pages: int = 3,
) -> dict:
    """Выполнить углублённый универсальный анализ PDF.

    Функция не заменяет :func:`fakecheck.pdf_forensics.analyze_pdf`, а
    дополняет его независимыми проверками. Любые ошибки разбора
    пробрасываются наверх: вызывающая сторона (обёртка в ``analyze_pdf``)
    должна перехватить их и вернуть базовый результат.
    """
    import fitz  # PyMuPDF
    import pikepdf

    # --- Метаданные, XMP, подписи (pikepdf) -------------------------------
    pdf = pikepdf.open(io.BytesIO(data))
    try:
        info_metadata = _extract_info_metadata(pdf)
        xmp = _extract_xmp(pdf)
        xmp_fields: dict[str, str | None] = xmp["fields"]
        xmp_history: list[dict[str, str]] = xmp["history"]

        xmp_info_mismatch = _compare_info_and_xmp(info_metadata, xmp_fields)

        document_id = _normalized_text(xmp_fields.get("xmpMM:DocumentID"))
        instance_id = _normalized_text(xmp_fields.get("xmpMM:InstanceID"))
        ids_differ = bool(document_id and instance_id and document_id != instance_id)
        xmp_edit_history = bool(len(xmp_history) > 1 or ids_differ)

        digital_signatures = _collect_signatures(pdf, data)

        try:
            page_count = len(pdf.pages)
        except Exception:
            page_count = 0
        try:
            object_count = len(pdf.objects)
        except Exception:
            object_count = 0

        result: dict[str, Any] = {
            "filename": filename,
            "pdf_version": str(pdf.pdf_version),
            "is_encrypted": bool(pdf.is_encrypted),
            "is_linearized": bool(pdf.is_linearized),
            "object_count": int(object_count),
            "page_count": int(page_count),
            "info_metadata": info_metadata,
            "xmp_metadata": xmp_fields,
            "xmp_history": xmp_history,
            "xmp_edit_history": xmp_edit_history,
            "xmp_info_mismatch": xmp_info_mismatch,
            "digital_signatures": digital_signatures,
            "post_signature_modification": bool(
                digital_signatures.get("post_signature_modification", False)
            ),
        }
    finally:
        try:
            pdf.close()
        except Exception:
            pass

    # --- Визуальные и структурные проверки (PyMuPDF) ----------------------
    document = fitz.open(stream=data, filetype="pdf")
    try:
        document_profile = _classify_document(document)
        whiteout_overlays = _detect_whiteout_overlays(document)
        hidden_text = _detect_hidden_text(document)
        annotations = _collect_annotations(document)
        ocg_layers = _collect_ocg_layers(document)
        active_elements = _count_active_elements(data, document)

        embedded_images, embedded_summary = _extract_embedded_images(
            document,
            data,
            filename,
            document_profile,
            run_ai=run_ai,
            max_embedded_images=int(max_embedded_images),
            max_scan_pages=int(max_scan_pages),
        )
    finally:
        try:
            document.close()
        except Exception:
            pass

    result.update(
        {
            "whiteout_overlays": whiteout_overlays,
            "hidden_text": hidden_text,
            "annotations": annotations,
            "ocg_layers": ocg_layers,
            "active_elements": active_elements,
            "document_profile": document_profile,
            "embedded_images": embedded_images,
            "embedded_tampering_summary": embedded_summary,
        }
    )
    return result
