"""Криминалистический анализ PDF-документов.

Основные задачи модуля:
- разбор дат PDF с неполными значениями и часовыми поясами;
- поиск всех инкрементальных ревизий по маркерам ``%%EOF``;
- сбор метаданных, текста и используемых шрифтов каждой ревизии;
- формирование набора индикаторов, указывающих на возможную правку.
"""

from __future__ import annotations

import difflib
import io
import logging
import re
from datetime import datetime, timedelta, timezone

from pypdf import PdfReader

from .hashing import compute_hashes, detect_file_type

# Маркер конца файла/ревизии. Захватываем завершающие пробелы и перевод
# строки, чтобы граница байтового среза была максимально точной.
_EOF_PATTERN = re.compile(rb"%%EOF(?:[ \t]*\r?\n|[ \t]*\r|[ \t]*)")

# Полная или частичная дата PDF: D:YYYY[MM[DD[HH[mm[SS]]]]] с зоной.
_PDF_DATE_PATTERN = re.compile(
    r"^(?:D:)?"
    r"(?P<year>\d{4})"
    r"(?P<month>\d{2})?"
    r"(?P<day>\d{2})?"
    r"(?P<hour>\d{2})?"
    r"(?P<minute>\d{2})?"
    r"(?P<second>\d{2})?"
    r"(?:"
    r"(?P<sign>[+-])(?P<tz_hour>\d{2})'?(?P<tz_minute>\d{2})?'?"
    r"|(?P<zulu>Z)"
    r")?$"
)

# Редакторы, которые часто упоминаются в метаданных при пересохранении.
_SUSPICIOUS_EDITORS: tuple[str, ...] = (
    "iLovePDF",
    "Smallpdf",
    "Sejda",
    "PDF24",
    "Canva",
    "LibreOffice",
    "Word",
    "Acrobat",
    "Foxit",
    "Nitro",
    "Photoshop",
    "GIMP",
    "Corel",
    "PDFescape",
    "Soda PDF",
    "PDFelement",
    "WPS",
    "Inkscape",
    "Illustrator",
    "Figma",
    "Photopea",
)

# Метаданные, которые нужно сохранить для каждой ревизии.
_REVISION_METADATA_KEYS: tuple[str, ...] = (
    "Producer",
    "Creator",
    "Author",
    "Title",
    "CreationDate",
    "ModDate",
)

# Префикс подмножества шрифта, например "ABCDEF+".
_SUBSET_PREFIX_PATTERN = re.compile(r"^[A-Z]{6}\+")


def parse_pdf_date(date_str: str | None) -> datetime | None:
    """Разобрать дату PDF в UTC-aware ``datetime``.

    Поддерживаются форматы ``D:YYYYMMDDHHmmSS+HH'mm'``,
    ``D:YYYYMMDDHHmmSS-HH'mm'``, ``D:YYYYMMDDHHmmSSZ``, даты без префикса
    ``D:``, неполные даты (вплоть до одного года) и смещения без апострофов.
    Если часовой пояс не указан, дата считается UTC. Невалидное значение
    или ``None`` даёт ``None``.
    """
    if not date_str or not isinstance(date_str, str):
        return None

    match = _PDF_DATE_PATTERN.match(date_str.strip())
    if match is None:
        return None

    parts = match.groupdict()

    def _part(name: str, default: int) -> int:
        value = parts[name]
        return int(value) if value is not None else default

    try:
        dt = datetime(
            year=_part("year", 1970),
            month=_part("month", 1),
            day=_part("day", 1),
            hour=_part("hour", 0),
            minute=_part("minute", 0),
            second=_part("second", 0),
        )
    except ValueError:
        # Например, 31 февраля или 25 часов.
        return None

    if parts["zulu"] is not None:
        return dt.replace(tzinfo=timezone.utc)

    if parts["sign"] is not None:
        tz_hour = int(parts["tz_hour"])
        tz_minute = int(parts["tz_minute"] or 0)
        if tz_hour > 23 or tz_minute > 59:
            return None
        sign = 1 if parts["sign"] == "+" else -1
        offset = timedelta(hours=tz_hour, minutes=tz_minute) * sign
        try:
            tzinfo = timezone(offset)
        except ValueError:
            return None
        return dt.replace(tzinfo=tzinfo).astimezone(timezone.utc)

    # Часовой пояс в PDF не указан - по умолчанию трактуем как UTC.
    return dt.replace(tzinfo=timezone.utc)


def _as_text(value: object) -> str | None:
    """Привести значение метаданных PDF к строке или ``None``."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _read_metadata(reader: PdfReader) -> dict:
    """Извлечь фиксированный набор метаданных из открытого PDF."""
    try:
        raw = reader.metadata or {}
    except Exception:
        raw = {}

    def _lookup(key: str) -> object:
        # pypdf хранит ключи вместе со слешем, но старые версии могли
        # возвращать их без слеша - поддерживаем оба варианта.
        for candidate in (f"/{key}", key):
            try:
                value = raw.get(candidate)
            except Exception:
                value = None
            if value is not None:
                return value
        return None

    metadata: dict[str, str | None] = {}
    for key in _REVISION_METADATA_KEYS:
        metadata[key] = _as_text(_lookup(key))
    return metadata


def _extract_text(reader: PdfReader) -> str:
    """Извлечь текст всех страниц, объединив его переводом строки."""
    chunks: list[str] = []
    for page in reader.pages:
        try:
            chunks.append(page.extract_text() or "")
        except Exception:
            # Повреждённая страница не должна прерывать анализ ревизии.
            chunks.append("")
    return "\n".join(chunks)


def _collect_page_fonts(page: object) -> set[str]:
    """Собрать имена ``/BaseFont`` страницы, включая вложенные Form XObject.

    Обход защищён от циклических ссылок по идентификаторам объектов PDF.
    """
    fonts: set[str] = set()
    visited: set[tuple[int, int] | int] = set()

    def _walk(resources: object, depth: int = 0) -> None:
        # Ограничение глубины - дополнительная страховка от сложных структур.
        if resources is None or depth > 32:
            return
        try:
            res = resources.get_object()  # type: ignore[attr-defined]
        except Exception:
            return
        if not isinstance(res, dict):
            return

        font_dict = res.get("/Font")
        if font_dict is not None:
            try:
                font_dict = font_dict.get_object()
            except Exception:
                font_dict = None
            if isinstance(font_dict, dict):
                for font_ref in font_dict.values():
                    try:
                        font = font_ref.get_object()
                    except Exception:
                        continue
                    if not isinstance(font, dict):
                        continue
                    base_font = font.get("/BaseFont")
                    if base_font is not None:
                        fonts.add(str(base_font).lstrip("/"))

        xobject_dict = res.get("/XObject")
        if xobject_dict is not None:
            try:
                xobject_dict = xobject_dict.get_object()
            except Exception:
                xobject_dict = None
            if not isinstance(xobject_dict, dict):
                return
            for xobject_ref in xobject_dict.values():
                marker: tuple[int, int] | int
                idnum = getattr(xobject_ref, "idnum", None)
                generation = getattr(xobject_ref, "generation", None)
                if idnum is not None:
                    marker = (int(idnum), int(generation or 0))
                else:
                    marker = id(xobject_ref)
                if marker in visited:
                    continue
                visited.add(marker)
                try:
                    xobject = xobject_ref.get_object()
                except Exception:
                    continue
                if not isinstance(xobject, dict):
                    continue
                if xobject.get("/Subtype") != "/Form":
                    continue
                _walk(xobject.get("/Resources"), depth + 1)

    try:
        _walk(page.get("/Resources"))  # type: ignore[attr-defined]
    except Exception:
        pass
    return fonts


def _extract_page_fonts(reader: PdfReader) -> list[list[str]]:
    """Вернуть отсортированные списки шрифтов для каждой страницы."""
    result: list[list[str]] = []
    for page in reader.pages:
        result.append(sorted(_collect_page_fonts(page)))
    return result


def _open_revision(slice_bytes: bytes) -> PdfReader | None:
    """Безопасно открыть байтовый срез PDF; битые срезы дают ``None``."""
    try:
        return PdfReader(io.BytesIO(slice_bytes))
    except Exception:
        return None


def extract_revisions(data: bytes) -> list[dict]:
    """Найти и разобрать все инкрементальные ревизии PDF.

    Каждый корректно открывающийся срез до очередного ``%%EOF`` считается
    ревизией. Ложные и повреждённые срезы молча пропускаются, поэтому
    нумерация ``revision`` всегда непрерывна (1..N).
    """
    revisions: list[dict] = []
    eof_matches = list(_EOF_PATTERN.finditer(data))

    # Битые срезы часто заставляют pypdf писать предупреждения в лог.
    # На время разбора поднимаем уровень, затем возвращаем прежний.
    pypdf_logger = logging.getLogger("pypdf")
    previous_level = pypdf_logger.level
    pypdf_logger.setLevel(logging.CRITICAL)
    try:
        for match in eof_matches:
            slice_bytes = data[: match.end()]
            reader = _open_revision(slice_bytes)
            if reader is None:
                continue
            try:
                if len(reader.pages) == 0:
                    # Пустой документ не является содержательной ревизией.
                    continue
                page_fonts = _extract_page_fonts(reader)
                revisions.append(
                    {
                        "revision": len(revisions) + 1,
                        "byte_end": match.end(),
                        "sha256": compute_hashes(slice_bytes)["sha256"],
                        "metadata": _read_metadata(reader),
                        "text": _extract_text(reader),
                        "fonts": sorted({font for fonts in page_fonts for font in fonts}),
                        "page_fonts": page_fonts,
                        "raw_bytes": slice_bytes,
                    }
                )
            except Exception:
                # Любая ошибка разбора конкретной ревизии не фатальна.
                continue
            finally:
                try:
                    reader.close()
                except Exception:
                    pass
    finally:
        pypdf_logger.setLevel(previous_level)

    return revisions


def _find_suspicious_editors(revisions: list[dict]) -> list[str]:
    """Найти упоминания известных редакторов в Producer/Creator."""
    found: list[str] = []
    for revision in revisions:
        metadata = revision.get("metadata") or {}
        haystack = " ".join(
            value for value in (metadata.get("Producer"), metadata.get("Creator")) if value
        ).lower()
        if not haystack:
            continue
        for editor in _SUSPICIOUS_EDITORS:
            if editor.lower() in haystack and editor not in found:
                found.append(editor)
    return found


def _producer_changed(revisions: list[dict]) -> dict | None:
    """Сравнить Producer/Creator первой и последней ревизии."""
    if len(revisions) < 2:
        return None
    first_meta = revisions[0].get("metadata") or {}
    last_meta = revisions[-1].get("metadata") or {}
    fields = ("Producer", "Creator")
    if all(first_meta.get(field) == last_meta.get(field) for field in fields):
        return None
    return {
        "first": {field: first_meta.get(field) for field in fields},
        "last": {field: last_meta.get(field) for field in fields},
    }


def _text_changed(revisions: list[dict]) -> dict | None:
    """Построчный diff текста первой и последней ревизии."""
    if len(revisions) < 2:
        return None
    first_lines = (revisions[0].get("text") or "").splitlines()
    last_lines = (revisions[-1].get("text") or "").splitlines()
    if first_lines == last_lines:
        return None

    removed: list[str] = []
    added: list[str] = []
    for line in difflib.ndiff(first_lines, last_lines):
        if line.startswith("- "):
            removed.append(line[2:])
        elif line.startswith("+ "):
            added.append(line[2:])
    if not removed and not added:
        return None
    return {"removed_lines": removed, "added_lines": added}


def _date_anomaly(revisions: list[dict]) -> dict | None:
    """Проверить хронологию CreationDate/ModDate.

    Сначала анализируется последняя ревизия (она отражает актуальное
    состояние документа), затем - любая ревизия с обратным порядком дат.
    """
    if not revisions:
        return None

    def _check(metadata: dict) -> dict | None:
        creation = parse_pdf_date(metadata.get("CreationDate"))
        modified = parse_pdf_date(metadata.get("ModDate"))
        if creation is None or modified is None:
            return None
        delta = (modified - creation).total_seconds()
        if delta < 0:
            anomaly_type = "mod_date_before_creation_date"
        elif delta > 60:
            anomaly_type = "mod_date_after_creation_date"
        else:
            return None
        return {
            "type": anomaly_type,
            "creation_date": creation.isoformat(),
            "mod_date": modified.isoformat(),
            "delta_seconds": delta,
        }

    last_anomaly = _check(revisions[-1].get("metadata") or {})
    if last_anomaly is not None:
        return last_anomaly

    for revision in revisions:
        anomaly = _check(revision.get("metadata") or {})
        if anomaly is not None:
            return anomaly
    return None


def _base_font_family(base_font: str) -> str:
    """Получить базовое семейство шрифта без тега подмножества и начертания."""
    family = _SUBSET_PREFIX_PATTERN.sub("", base_font)
    family = re.split(r"[-,_]", family, maxsplit=1)[0]
    return family.strip()


def _font_subset_drift(revisions: list[dict]) -> list[str]:
    """Найти страницы последней ревизии с подозрительным набором шрифтов."""
    if not revisions:
        return []

    problems: list[str] = []
    last = revisions[-1]
    page_fonts = last.get("page_fonts") or []
    for index, fonts in enumerate(page_fonts, start=1):
        subset_tags: set[str] = set()
        for font in fonts:
            prefix_match = _SUBSET_PREFIX_PATTERN.match(font)
            if prefix_match is not None:
                subset_tags.add(prefix_match.group(0)[:6])
        families = {_base_font_family(font) for font in fonts if font}
        reasons: list[str] = []
        if len(subset_tags) > 2:
            reasons.append(f"подмножеств шрифтов: {len(subset_tags)}")
        if len(families) >= 3:
            reasons.append(f"базовых семейств: {len(families)}")
        if reasons:
            problems.append(
                f"Страница {index}: " + ", ".join(reasons) + f" ({', '.join(sorted(families))})"
            )
    return problems


def analyze_pdf(
    data: bytes,
    filename: str = "document.pdf",
    *,
    deep: bool = True,
    run_ai: bool = False,
) -> dict:
    """Выполнить полный криминалистический анализ PDF.

    Возвращает метаданные файла, список ревизий и словарь индикаторов,
    которые затем используются модулем оценки риска.

    При ``deep=True`` дополнительно выполняется углублённый анализ
    (:mod:`fakecheck.pdf_deep`). Ошибки глубокого разбора не влияют на
    базовый результат: в ``deep_analysis`` в этом случае будет ``None``.
    """
    hashes = compute_hashes(data)
    file_type = detect_file_type(data, filename)

    eof_matches = list(_EOF_PATTERN.finditer(data))
    eof_count = len(eof_matches)
    trailing_bytes = len(data) - eof_matches[-1].end() if eof_matches else len(data)

    revisions = extract_revisions(data)

    indicators = {
        "multiple_revisions": bool(len(revisions) > 1 or eof_count > 1),
        "producer_changed": _producer_changed(revisions),
        "text_changed_across_revisions": _text_changed(revisions),
        "suspicious_editor": _find_suspicious_editors(revisions),
        "date_anomaly": _date_anomaly(revisions),
        "font_subset_drift": _font_subset_drift(revisions),
        "trailing_bytes_anomaly": trailing_bytes > 16,
    }

    deep_analysis: dict | None = None
    if deep:
        # Значения по умолчанию гарантируют наличие новых ключей даже на
        # повреждённых PDF, где глубокий анализ недоступен.
        indicators.update(
            {
                "xmp_info_mismatch": [],
                "xmp_edit_history": False,
                "whiteout_overlays": [],
                "post_signature_modification": False,
                "suspicious_annotations": [],
                "active_security_elements": {},
                "embedded_image_tampering": False,
            }
        )
        try:
            from .pdf_deep import analyze_pdf_deep

            deep_analysis = analyze_pdf_deep(data, filename, run_ai=run_ai)
        except Exception:
            # Повреждённый или нестандартный PDF не должен ломать базовый
            # анализ и обратную совместимость.
            deep_analysis = None

        if deep_analysis is not None:
            indicators["xmp_info_mismatch"] = deep_analysis.get("xmp_info_mismatch") or []
            indicators["xmp_edit_history"] = bool(
                deep_analysis.get("xmp_edit_history", False)
            )
            indicators["whiteout_overlays"] = (
                deep_analysis.get("whiteout_overlays") or []
            )
            indicators["post_signature_modification"] = bool(
                deep_analysis.get("post_signature_modification", False)
            )
            indicators["suspicious_annotations"] = (
                deep_analysis.get("annotations") or []
            )
            indicators["active_security_elements"] = {
                key: value
                for key, value in (
                    deep_analysis.get("active_elements") or {}
                ).items()
                if value
            }
            embedded_summary = (
                deep_analysis.get("embedded_tampering_summary") or {}
            )
            indicators["embedded_image_tampering"] = bool(
                embedded_summary.get("tampered_count", 0)
            )

    result = {
        "filename": filename,
        "hashes": hashes,
        "file_type": file_type,
        "eof_count": eof_count,
        "trailing_bytes": trailing_bytes,
        "revisions": revisions,
        "indicators": indicators,
    }
    if deep:
        result["deep_analysis"] = deep_analysis
    return result
