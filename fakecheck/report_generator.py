"""Формирование PDF-протокола криминалистической проверки.

Отчёт строится на fpdf2 со встроенными TTF-шрифтами DejaVu, которые
поддерживают кириллицу. Длинные технические строки (хеши, имена шрифтов)
переносятся посимвольно, чтобы избежать ошибок разметки.
"""

from __future__ import annotations

import re
from datetime import datetime
from functools import lru_cache

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from .scoring import RiskAssessment

FONT_REGULAR = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

# Символы, которые могут встретиться в извлечённом тексте и ломают вывод.
_CONTROL_CHARACTERS = {
    ord("\x00"): " ",
    ord("\r"): " ",
    ord("\t"): " ",
}

_SEVERITY_LABELS = {
    "high": "высокая",
    "medium": "средняя",
    "low": "низкая",
}

_LEVEL_LABELS = {
    "low": "низкий",
    "medium": "средний",
    "high": "высокий",
}

# Допустимые символы шестнадцатеричной строки для номера протокола.
_HEX_DIGITS = set("0123456789abcdef")


def _protocol_number(analysis: dict) -> str:
    """Сформировать номер протокола по первым 8 символам SHA-256.

    Аргументы:
        analysis: результат анализа файла.

    Возвращает строку вида ``FC-1A2B3C4D``. Если хеш отсутствует или
    повреждён, используется безопасный резервный номер, чтобы шапка
    протокола всегда оставалась заполненной.
    """
    hashes = analysis.get("hashes") or {}
    sha256 = str(hashes.get("sha256") or "").strip().lower()
    if len(sha256) >= 8 and all(ch in _HEX_DIGITS for ch in sha256[:8]):
        return f"FC-{sha256[:8].upper()}"
    return "FC-00000000"


def _generated_at() -> str:
    """Вернуть дату и время формирования протокола в локальном часовом поясе."""
    return datetime.now().astimezone().strftime("%d.%m.%Y %H:%M:%S %Z")


def _clean_text(value: object) -> str:
    """Привести произвольное значение к безопасной для fpdf строке."""
    if value is None:
        return "не указано"
    text = str(value).translate(_CONTROL_CHARACTERS)
    # Управляющие символы вне таблицы заменяем пробелом.
    text = "".join(ch if ch >= " " or ch in "\n" else " " for ch in text)
    return text.strip() or "не указано"


def _wrap_mode(text: str) -> str:
    """Выбрать режим переноса: длинные токены режем по символам."""
    longest_token = max((len(token) for token in text.split()), default=0)
    return "CHAR" if longest_token > 40 else "WORD"


@lru_cache(maxsize=1)
def _font_codepoints() -> frozenset[int] | None:
    """Вернуть Unicode-коды, для которых в DejaVuSans есть глиф.

    Используется для безопасного вывода ответа ИИ: fpdf2 возбуждает
    исключение, если в шрифте нет символа (например, цветного эмодзи).
    Если ``fontTools`` недоступен, возвращается ``None`` и включается
    консервативный резервный фильтр.
    """
    try:
        from fontTools.ttLib import TTFont

        font = TTFont(FONT_REGULAR, fontNumber=0)
        try:
            cmap = font.getBestCmap() or {}
            return frozenset(int(code) for code in cmap.keys())
        finally:
            font.close()
    except Exception:
        return None


def _strip_markdown(text: str) -> str:
    """Убрать из Markdown-ответа заголовки, звёздочки и служебную разметку."""
    cleaned_lines: list[str] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.lstrip()
        if stripped.startswith("#"):
            line = stripped.lstrip("#").lstrip()
        # Горизонтальные разделители Markdown превращаем в пустую строку.
        if len(line.strip()) >= 3 and set(line.strip()) <= {"-", "*", "_"}:
            line = ""
        line = line.replace("**", "").replace("*", "").replace("`", "")
        cleaned_lines.append(line)

    cleaned = "\n".join(cleaned_lines)
    # Ссылки [текст](адрес) оставляем только текстом.
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", cleaned)
    # Маркеры цитат в начале строки.
    cleaned = re.sub(r"(?m)^\s*>\s?", "", cleaned)
    return cleaned


def _sanitize_llm_text(text: str) -> str:
    """Подготовить текст ИИ к выводу fpdf2 без ошибок отсутствующих глифов."""
    cleaned = _strip_markdown(text)
    supported = _font_codepoints()
    result_chars: list[str] = []
    for char in cleaned:
        if char.isspace():
            # Нестандартные пробелы приводим к обычным, чтобы не искать глиф.
            result_chars.append("\n" if char == "\n" else ("\t" if char == "\t" else " "))
            continue
        code = ord(char)
        if supported is not None:
            if code in supported:
                result_chars.append(char)
            continue
        # Резервный режим без fontTools: убираем эмодзи и вариационные селекторы.
        if code > 0xFFFF:
            continue
        if 0xFE00 <= code <= 0xFE0F or code in (0x200D, 0x20E3):
            continue
        if 0x2600 <= code <= 0x27BF or 0x2B00 <= code <= 0x2BFF:
            continue
        result_chars.append(char)
    return "".join(result_chars)


class _ProtocolPDF(FPDF):
    """Внутренний класс документа с helpers для разделов и полей."""

    def __init__(self) -> None:
        super().__init__(format="A4", unit="mm")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(15, 15, 15)
        self.add_font("DejaVu", "", FONT_REGULAR)
        self.add_font("DejaVu", "B", FONT_BOLD)
        self.set_title("Протокол криминалистической проверки файла")
        self.set_author("FakePDF — Rakhat Begimbetov, Oteu Islam")

    def multi_cell(self, w, h=None, text="", *args, **kwargs):
        """Обёртка над ``multi_cell`` с выравниванием по левому краю.

        fpdf2 по умолчанию выравнивает текст по ширине, из-за чего в
        протоколе появляются растянутые пробелы. Для отчёта удобнее
        обычное левое выравнивание.
        """
        kwargs.setdefault("align", "L")
        return super().multi_cell(w, h, text, *args, **kwargs)

    def footer(self) -> None:
        """Колонтитул с номером страницы."""
        self.set_y(-12)
        self.set_font("DejaVu", "", 8)
        self.set_text_color(120, 120, 120)
        self.cell(
            0,
            5,
            f"FakePDF — Rakhat Begimbetov, Oteu Islam | страница {self.page_no()}",
            align="C",
        )

    def section_title(self, number: int, title: str) -> None:
        """Напечатать заголовок раздела с отступом сверху."""
        self.ln(3)
        if self.get_y() > self.h - 40:
            self.add_page()
        self.set_font("DejaVu", "B", 13)
        self.set_text_color(20, 45, 90)
        self.multi_cell(
            0,
            8,
            f"{number}. {title}",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_draw_color(20, 45, 90)
        self.set_line_width(0.4)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(2)
        self.set_text_color(0, 0, 0)

    def _write_value(self, value: object, size: float = 10) -> None:
        """Вывести значение с автоматическим выбором режима переноса."""
        text = _clean_text(value)
        self.set_font("DejaVu", "", size)
        self.multi_cell(
            0,
            5.5,
            text,
            wrapmode=_wrap_mode(text),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    def kv(self, label: str, value: object) -> None:
        """Вывести пару «подпись - значение» вертикальным блоком."""
        self.set_font("DejaVu", "B", 9)
        self.set_text_color(90, 90, 90)
        self.multi_cell(
            0,
            5,
            f"{label}:",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_text_color(0, 0, 0)
        self._write_value(value)
        self.ln(1)

    def paragraph(self, text: object, size: float = 10, style: str = "") -> None:
        """Вывести абзац обычного текста."""
        cleaned = _clean_text(text)
        self.set_font("DejaVu", style, size)
        self.multi_cell(
            0,
            5.5,
            cleaned,
            wrapmode=_wrap_mode(cleaned),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    def subheading(self, title: str) -> None:
        """Напечатать подзаголовок внутри раздела деталей."""
        if self.get_y() > self.h - 45:
            self.add_page()
        self.ln(1)
        self.set_font("DejaVu", "B", 10.5)
        self.set_text_color(20, 45, 90)
        self.multi_cell(
            0,
            6,
            _clean_text(title),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_text_color(0, 0, 0)

    def note_box(self, text: str) -> None:
        """Вывести выделенный серый блок примечания."""
        cleaned = _clean_text(text)
        self.set_fill_color(242, 244, 248)
        self.set_font("DejaVu", "", 9)
        self.multi_cell(
            0,
            5.5,
            cleaned,
            border=0,
            fill=True,
            wrapmode=_wrap_mode(cleaned),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )


def _format_size(size_bytes: int) -> str:
    """Отформатировать размер файла в байтах и килобайтах."""
    return f"{size_bytes} байт ({size_bytes / 1024:.2f} КиБ)"


def _render_identification(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 1: имя файла, тип, расширение и контрольные суммы."""
    pdf.section_title(1, "Идентификация файла и криптографические хеши")

    hashes = analysis.get("hashes") or {}
    file_type = analysis.get("file_type") or {}

    pdf.kv("Имя файла", analysis.get("filename"))
    pdf.kv("Определённый тип", file_type.get("file_type"))
    pdf.kv("Расширение файла", file_type.get("extension") or "отсутствует")
    pdf.kv(
        "Соответствие расширения сигнатуре",
        "да" if file_type.get("extension_match") else "нет",
    )
    pdf.kv("Сигнатура (первые 8 байт, hex)", file_type.get("magic_hex"))
    pdf.kv("Размер", _format_size(int(hashes.get("size_bytes") or 0)))
    pdf.kv("SHA-256", hashes.get("sha256"))
    pdf.kv("MD5", hashes.get("md5"))


def _render_assessment(pdf: _ProtocolPDF, assessment: RiskAssessment) -> None:
    """Раздел 2: итоговый балл, вердикт и сводка."""
    pdf.section_title(2, "Итоговая оценка риска")
    pdf.kv("Балл риска", f"{assessment.score} из 100")
    pdf.kv("Уровень риска", _LEVEL_LABELS.get(assessment.verdict_level, assessment.verdict_level))
    pdf.kv("Вердикт", assessment.verdict)
    pdf.kv("Сводка", assessment.summary)


def _render_findings(pdf: _ProtocolPDF, assessment: RiskAssessment) -> None:
    """Раздел 3: найденные индикаторы и ссылки на стандарты."""
    pdf.section_title(3, "Выявленные индикаторы и ссылки на стандарты")

    if not assessment.findings:
        pdf.paragraph(
            "Индикаторов модификации не обнаружено. Проверка носила "
            "методический характер и не заменяет комплексную экспертизу."
        )
        return

    for index, finding in enumerate(assessment.findings, start=1):
        if pdf.get_y() > pdf.h - 55:
            pdf.add_page()
        pdf.set_font("DejaVu", "B", 10.5)
        pdf.multi_cell(
            0,
            6,
            f"{index}. {_clean_text(finding.title)}",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.set_font("DejaVu", "", 8.5)
        pdf.set_text_color(90, 90, 90)
        pdf.multi_cell(
            0,
            5,
            (
                f"Код: {finding.code} | Вес: {finding.weight} | "
                f"Критичность: {_SEVERITY_LABELS.get(finding.severity, finding.severity)}"
            ),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.set_text_color(0, 0, 0)
        pdf.paragraph(finding.description, size=9.5)
        pdf.set_font("DejaVu", "", 8.5)
        pdf.set_text_color(20, 45, 90)
        pdf.multi_cell(
            0,
            5,
            f"Ссылка: {_clean_text(finding.standard_ref)}",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.set_text_color(0, 0, 0)
        pdf.ln(2)


def _render_revision_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4 для PDF: история ревизий, текст и различия."""
    revisions = analysis.get("revisions") or []

    pdf.kv("Количество маркеров %%EOF", analysis.get("eof_count"))
    pdf.kv("Байт после последнего %%EOF", analysis.get("trailing_bytes"))
    pdf.kv("Валидных ревизий", len(revisions))

    if not revisions:
        pdf.note_box("Ревизии не извлечены: структура PDF повреждена или нестандартна.")
        return

    for revision in revisions:
        header = (
            f"Ревизия {revision.get('revision')} "
            f"(граница {revision.get('byte_end')} байт)"
        )
        pdf.set_font("DejaVu", "B", 10.5)
        pdf.set_text_color(20, 45, 90)
        pdf.multi_cell(0, 6, header, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(0, 0, 0)

        pdf.kv("SHA-256 среза", revision.get("sha256"))

        metadata = revision.get("metadata") or {}
        for key in ("Producer", "Creator", "Author", "Title", "CreationDate", "ModDate"):
            pdf.kv(key, metadata.get(key))

        fonts = revision.get("fonts") or []
        pdf.kv("Шрифты", ", ".join(fonts) if fonts else "не обнаружены")

        text = (revision.get("text") or "").strip()
        pdf.set_font("DejaVu", "B", 9)
        pdf.set_text_color(90, 90, 90)
        pdf.multi_cell(0, 5, "Восстановленный текст:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(0, 0, 0)
        if text:
            pdf.note_box(text)
        else:
            pdf.paragraph("Текстовый слой отсутствует или пуст.", size=9)
        pdf.ln(2)

    difference = (analysis.get("indicators") or {}).get("text_changed_across_revisions")
    if difference:
        pdf.set_font("DejaVu", "B", 10.5)
        pdf.multi_cell(
            0,
            6,
            "Различия текста первой и последней ревизии:",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        removed = difference.get("removed_lines") or []
        added = difference.get("added_lines") or []
        if removed:
            pdf.set_font("DejaVu", "B", 9)
            pdf.multi_cell(0, 5, "Удалённые строки:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for line in removed:
                pdf.paragraph(f"— {line}", size=9)
        if added:
            pdf.set_font("DejaVu", "B", 9)
            pdf.multi_cell(0, 5, "Добавленные строки:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            for line in added:
                pdf.paragraph(f"+ {line}", size=9)


def _render_image_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4 для изображения: параметры, EXIF и статистика ELA."""
    info = analysis.get("image_info") or {}
    exif = analysis.get("exif") or {}
    ela_stats = analysis.get("ela_stats") or {}

    pdf.kv("Формат", info.get("format"))
    pdf.kv("Размер изображения", f"{info.get('width')} x {info.get('height')} пикселей")
    pdf.kv("Цветовой режим", info.get("mode"))

    pdf.set_font("DejaVu", "B", 10.5)
    pdf.multi_cell(0, 6, "Метаданные EXIF", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.kv("EXIF присутствует", "да" if exif.get("has_exif") else "нет")
    pdf.kv("Software", exif.get("software"))
    editors = exif.get("detected_editors") or []
    pdf.kv("Обнаруженные редакторы", ", ".join(editors) if editors else "не обнаружены")

    tags = exif.get("tags") or {}
    if tags:
        for name, value in tags.items():
            # Software уже выведен отдельной строкой выше.
            if str(name) == "Software":
                continue
            pdf.kv(str(name), value)
    else:
        pdf.paragraph("Читаемые EXIF-теги отсутствуют.", size=9)

    pdf.ln(1)
    pdf.set_font("DejaVu", "B", 10.5)
    pdf.multi_cell(0, 6, "Статистика ELA", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.kv("Средняя ошибка", f"{float(ela_stats.get('mean_error') or 0.0):.4f}")
    pdf.kv("Максимальная ошибка", f"{float(ela_stats.get('max_error') or 0.0):.4f}")
    pdf.kv("Ошибка 99-го перцентиля", f"{float(ela_stats.get('p99_error') or 0.0):.4f}")
    pdf.kv(
        "Коэффициент локального контраста",
        f"{float(ela_stats.get('high_contrast_ratio') or 0.0):.4f}",
    )


def _render_deep_pdf_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4 для PDF: углублённый анализ pikepdf/PyMuPDF."""
    deep = analysis.get("deep_analysis") or {}
    if not isinstance(deep, dict) or not deep:
        return

    pdf.subheading("Углублённый анализ структуры PDF")
    pdf.kv("Версия PDF", deep.get("pdf_version"))
    pdf.kv("Профиль документа", deep.get("document_profile"))
    pdf.kv("Страниц", deep.get("page_count"))
    pdf.kv("Объектов", deep.get("object_count"))
    pdf.kv("Шифрование", "да" if deep.get("is_encrypted") else "нет")
    pdf.kv("Линеаризован", "да" if deep.get("is_linearized") else "нет")

    info_metadata = deep.get("info_metadata") or {}
    xmp_metadata = deep.get("xmp_metadata") or {}
    xmp_history = deep.get("xmp_history") or []
    if info_metadata or xmp_metadata or xmp_history:
        pdf.subheading("XMP и словарь /Info")
        pdf.kv(
            "XMP присутствует",
            "да" if any(value for value in xmp_metadata.values()) else "нет",
        )
        for key in ("Producer", "Creator", "CreationDate", "ModDate"):
            pdf.kv(f"/Info {key}", info_metadata.get(key))
        for key in (
            "pdf:Producer",
            "xmp:CreatorTool",
            "xmp:CreateDate",
            "xmp:ModifyDate",
            "xmp:MetadataDate",
            "xmpMM:DocumentID",
            "xmpMM:InstanceID",
        ):
            pdf.kv(key, xmp_metadata.get(key))
        pdf.kv("Событий XMP History", len(xmp_history))
        for index, event in enumerate(xmp_history[:20], start=1):
            if not isinstance(event, dict):
                continue
            parts = [
                f"{key}={value}"
                for key, value in event.items()
                if value
            ]
            if parts:
                pdf.paragraph(f"{index}. " + "; ".join(parts), size=8.5)

        mismatches = deep.get("xmp_info_mismatch") or []
        if mismatches:
            pdf.set_font("DejaVu", "B", 9)
            pdf.multi_cell(
                0,
                5,
                "Расхождения XMP и /Info:",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            for item in mismatches:
                if isinstance(item, dict):
                    pdf.paragraph(
                        f"{item.get('field')}: /Info={item.get('info')} <> "
                        f"XMP={item.get('xmp')}",
                        size=8.5,
                    )

    whiteouts = deep.get("whiteout_overlays") or []
    if whiteouts:
        pdf.subheading("Перекрытия текста (whiteout)")
        for index, item in enumerate(whiteouts, start=1):
            if not isinstance(item, dict):
                continue
            rect = item.get("rect") or []
            rect_text = ", ".join(str(value) for value in rect)
            pdf.paragraph(
                f"{index}. Страница {item.get('page')}, область [{rect_text}], "
                f"площадь={item.get('area_ratio')}, перекрытый текст: "
                f"{item.get('covered_text') or 'не извлечён'}",
                size=8.5,
            )

    hidden_text = deep.get("hidden_text") or []
    if hidden_text:
        pdf.subheading("Скрытый текст")
        for index, item in enumerate(hidden_text[:20], start=1):
            if not isinstance(item, dict):
                continue
            pdf.paragraph(
                f"{index}. Страница {item.get('page')}, причина="
                f"{item.get('reason')}, текст: {item.get('text')}",
                size=8.5,
            )

    ocg_layers = deep.get("ocg_layers") or []
    if ocg_layers:
        pdf.subheading("Необязательные слои (OCG)")
        for item in ocg_layers:
            if not isinstance(item, dict):
                continue
            pdf.paragraph(
                f"Слой {item.get('name') or item.get('xref')}: "
                f"включён={'да' if item.get('on') else 'нет'}, "
                f"usage={item.get('usage') or 'нет'}",
                size=8.5,
            )

    active_elements = deep.get("active_elements") or {}
    active_truthy = {
        str(key): value
        for key, value in active_elements.items()
        if value
    }
    if active_truthy:
        pdf.subheading("Активные элементы (pdfid)")
        pdf.kv(
            "Найдено",
            ", ".join(f"{key}={value}" for key, value in sorted(active_truthy.items())),
        )

    annotations = deep.get("annotations") or []
    if annotations:
        pdf.subheading("Аннотации")
        for index, item in enumerate(annotations[:30], start=1):
            if not isinstance(item, dict):
                continue
            pdf.paragraph(
                f"{index}. Страница {item.get('page')}, тип={item.get('type')}, "
                f"автор={item.get('author') or 'не указан'}, "
                f"содержимое={item.get('content') or 'пусто'}",
                size=8.5,
            )

    signature_container = deep.get("digital_signatures")
    if isinstance(signature_container, dict):
        signature_list = signature_container.get("signatures") or []
        post_signature = signature_container.get("post_signature_modification")
    else:
        try:
            signature_list = list(signature_container or [])
        except TypeError:
            signature_list = []
        post_signature = deep.get("post_signature_modification")
    if signature_list or post_signature:
        pdf.subheading("Цифровые подписи и ByteRange")
        pdf.kv(
            "Модификация после подписания",
            "да" if post_signature else "нет",
        )
        for index, signature in enumerate(signature_list, start=1):
            if not isinstance(signature, dict):
                continue
            byte_range = signature.get("byte_range") or []
            pdf.kv(f"Подпись {index}: имя", signature.get("name"))
            pdf.kv("Дата", signature.get("date"))
            pdf.kv("Причина", signature.get("reason"))
            pdf.kv("SubFilter", signature.get("subfilter"))
            pdf.kv(
                "ByteRange",
                ", ".join(str(value) for value in byte_range)
                if byte_range
                else "не указан",
            )
            pdf.kv(
                "Покрывает весь файл",
                "да" if signature.get("covers_whole_file") else "нет",
            )

    embedded_images = deep.get("embedded_images") or []
    embedded_summary = deep.get("embedded_tampering_summary") or {}
    if embedded_images or embedded_summary:
        pdf.subheading("Встроенные изображения и сканы")
        pdf.kv("Проанализировано", embedded_summary.get("total_analyzed"))
        pdf.kv("Подозрительных", embedded_summary.get("tampered_count"))
        pdf.kv(
            "Максимальный балл риска",
            f"{embedded_summary.get('max_risk_score')} из 100",
        )
        for index, item in enumerate(embedded_images, start=1):
            if not isinstance(item, dict):
                continue
            pdf.paragraph(
                f"{item.get('id') or index}. {item.get('filename')} | "
                f"страница {item.get('page')} | "
                f"{item.get('width')}x{item.get('height')} | "
                f"источник={item.get('source')} | "
                f"риск={item.get('risk_score')} ({item.get('verdict_level')})",
                size=8.5,
            )
            findings_summary = item.get("findings_summary") or []
            if findings_summary:
                pdf.paragraph(
                    "Индикаторы: "
                    + ", ".join(str(code) for code in findings_summary),
                    size=8,
                )


def _format_percent(value: object) -> str:
    """Отформатировать вероятность 0..1 в проценты для протокола."""
    if isinstance(value, (int, float)):
        return f"{float(value) * 100:.1f}%"
    return "н/д"


def _render_deep_image_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4 для изображения: XMP, PNG, DQT, C2PA и визуальные методы."""
    metadata = analysis.get("metadata") or {}
    if not isinstance(metadata, dict) or not metadata:
        return

    pdf.subheading("Углублённые метаданные изображения")
    xmp = metadata.get("xmp") or {}
    pdf.kv("XMP присутствует", "да" if xmp.get("present") else "нет")
    pdf.kv("CreatorTool", xmp.get("creator_tool"))
    pdf.kv("XMP CreateDate", xmp.get("create_date"))
    pdf.kv("XMP ModifyDate", xmp.get("modify_date"))
    pdf.kv("XMP MetadataDate", xmp.get("metadata_date"))
    pdf.kv("XMP DocumentID", xmp.get("document_id"))
    pdf.kv("XMP InstanceID", xmp.get("instance_id"))
    xmp_editors = xmp.get("detected_editors") or []
    pdf.kv(
        "Редакторы в XMP",
        ", ".join(str(item) for item in xmp_editors) if xmp_editors else "не обнаружены",
    )
    pdf.kv("Событий XMP History", len(xmp.get("history") or []))
    ai_markers = xmp.get("ai_markers") or []
    pdf.kv(
        "AI-маркеры XMP",
        ", ".join(str(item) for item in ai_markers) if ai_markers else "не обнаружены",
    )

    all_editors = metadata.get("all_detected_editors") or []
    pdf.kv(
        "Все обнаруженные редакторы",
        ", ".join(str(item) for item in all_editors) if all_editors else "не обнаружены",
    )
    generator_markers = metadata.get("ai_generator_markers") or []
    pdf.kv(
        "AI-маркеры генерации",
        ", ".join(str(item) for item in generator_markers)
        if generator_markers
        else "не обнаружены",
    )

    dates = metadata.get("dates") or {}
    for key, value in dates.items():
        pdf.kv(f"Дата {key}", value)
    date_anomaly = metadata.get("date_anomaly")
    if date_anomaly:
        pdf.kv(
            "Аномалия дат",
            date_anomaly.get("reason")
            if isinstance(date_anomaly, dict)
            else date_anomaly,
        )

    iptc = metadata.get("iptc") or {}
    if iptc.get("available"):
        pdf.subheading("IPTC")
        for name, value in (iptc.get("tags") or {}).items():
            pdf.kv(str(name), value)

    icc = metadata.get("icc") or {}
    if icc.get("present"):
        pdf.subheading("ICC-профиль")
        pdf.kv("Описание", icc.get("description"))
        pdf.kv(
            "Подозрительный профиль",
            "да" if icc.get("suspicious_profile") else "нет",
        )

    png_chunks = metadata.get("png_chunks") or {}
    if png_chunks.get("present"):
        pdf.subheading("Текстовые чанки PNG")
        text_keys = png_chunks.get("text_keys") or []
        pdf.kv(
            "Ключи",
            ", ".join(str(item) for item in text_keys) if text_keys else "нет",
        )
        for key, value in (png_chunks.get("text") or {}).items():
            pdf.kv(str(key), value)
        png_editors = png_chunks.get("detected_editors") or []
        pdf.kv(
            "Редакторы",
            ", ".join(str(item) for item in png_editors)
            if png_editors
            else "не обнаружены",
        )
        png_ai = png_chunks.get("ai_markers") or []
        pdf.kv(
            "AI-маркеры",
            ", ".join(str(item) for item in png_ai) if png_ai else "не обнаружены",
        )

    jpeg_dqt = metadata.get("jpeg_dqt") or {}
    if jpeg_dqt.get("available"):
        pdf.subheading("Таблицы квантования JPEG (DQT)")
        pdf.kv("Таблиц", jpeg_dqt.get("table_count"))
        pdf.kv("Оценка качества", jpeg_dqt.get("estimated_quality"))
        pdf.kv("Отпечаток", jpeg_dqt.get("fingerprint"))
        pdf.kv(
            "Нестандартные таблицы",
            "да" if jpeg_dqt.get("non_standard") else "нет",
        )
        for entry in jpeg_dqt.get("per_table") or []:
            if not isinstance(entry, dict):
                continue
            pdf.paragraph(
                f"Таблица {entry.get('table_id')}: quality="
                f"{entry.get('quality')}, kind={entry.get('kind')}, "
                f"mean_abs_error={entry.get('mean_abs_error')}",
                size=8.5,
            )

    thumbnail = metadata.get("thumbnail_check") or {}
    pdf.subheading("Встроенная EXIF-миниатюра")
    pdf.kv("Присутствует", "да" if thumbnail.get("has_thumbnail") else "нет")
    similarity = thumbnail.get("similarity")
    pdf.kv(
        "Сходство с основной картинкой",
        f"{float(similarity):.4f}"
        if isinstance(similarity, (int, float))
        else "не рассчитано",
    )
    if thumbnail.get("has_thumbnail"):
        pdf.kv(
            "Совпадает",
            "нет" if thumbnail.get("mismatch") else "да",
        )

    c2pa = metadata.get("c2pa") or {}
    pdf.subheading("C2PA-манифест")
    pdf.kv("Библиотека доступна", "да" if c2pa.get("available") else "нет")
    pdf.kv("Манифест найден", "да" if c2pa.get("has_manifest") else "нет")
    pdf.kv("Claim generator", c2pa.get("claim_generator"))
    pdf.kv("ИИ-генерация", "да" if c2pa.get("ai_generated") else "нет")

    pdf.subheading("Шум, JPEG Ghost и Copy-Move")
    noise_stats = analysis.get("noise_stats") or {}
    pdf.kv(
        "Шум: коэффициент вариации",
        f"{float(noise_stats.get('noise_cv') or 0.0):.4f}",
    )
    pdf.kv(
        "Шум: max z-score",
        f"{float(noise_stats.get('max_zscore') or 0.0):.4f}",
    )
    pdf.kv(
        "Шум: доля блоков-выбросов",
        f"{float(noise_stats.get('outlier_block_ratio') or 0.0):.4f}",
    )
    pdf.kv("Шум: аномалия", "да" if noise_stats.get("anomalous") else "нет")

    ghost_stats = analysis.get("ghost_stats") or {}
    pdf.kv("Ghost: родное качество", ghost_stats.get("best_quality"))
    pdf.kv(
        "Ghost: contrast_ratio",
        f"{float(ghost_stats.get('contrast_ratio') or 0.0):.4f}",
    )
    pdf.kv(
        "Ghost: anomaly_score",
        f"{float(ghost_stats.get('anomaly_score') or 0.0):.4f}",
    )
    pdf.kv("Ghost: аномалия", "да" if ghost_stats.get("anomalous") else "нет")

    copy_move_stats = analysis.get("copy_move_stats") or {}
    pdf.kv("Copy-Move: совпадений", copy_move_stats.get("matched_pairs"))
    pdf.kv("Copy-Move: крупнейший кластер", copy_move_stats.get("largest_cluster"))
    pdf.kv("Copy-Move: кластеров", copy_move_stats.get("cluster_count"))
    pdf.kv(
        "Copy-Move: аномалия",
        "да" if copy_move_stats.get("anomalous") else "нет",
    )

    ai_analysis = analysis.get("ai_analysis") or {}
    if ai_analysis:
        pdf.subheading("Нейросетевой анализ изображения")
        pdf.kv("Статус", ai_analysis.get("status"))
        pdf.kv("Итоговый вердикт", ai_analysis.get("summary_verdict"))
        pdf.kv("Резюме", ai_analysis.get("summary_text"))

        trufor = ai_analysis.get("trufor") or {}
        pdf.kv("Детектор правок: статус", trufor.get("status"))
        pdf.kv(
            "Детектор правок: вероятность правки",
            _format_percent(trufor.get("tamper_probability")),
        )
        pdf.kv(
            "Детектор правок: доля изменённой площади",
            _format_percent(trufor.get("edited_area_ratio")),
        )
        pdf.kv(
            "Детектор правок: подозрительных областей",
            len(trufor.get("suspicious_regions") or []),
        )
        if trufor.get("error"):
            pdf.kv("Детектор правок: ошибка", trufor.get("error"))

        ai_generated = ai_analysis.get("ai_generated") or {}
        pdf.kv("Классификатор ИИ-генерации: статус", ai_generated.get("status"))
        pdf.kv(
            "Классификатор ИИ-генерации: вероятность",
            _format_percent(ai_generated.get("ai_generated_probability")),
        )
        pdf.kv("Классификатор ИИ-генерации: метка", ai_generated.get("predicted_label"))
        if ai_generated.get("error"):
            pdf.kv("Классификатор ИИ-генерации: ошибка", ai_generated.get("error"))


def _render_llm_report(pdf: _ProtocolPDF, llm_report: str) -> None:
    """Раздел 5: экспертный Markdown-ответ ИИ, безопасно очищенный для fpdf2."""
    pdf.section_title(
        5,
        "Экспертное заключение ИИ-аналитика",
    )
    sanitized = _sanitize_llm_text(llm_report)
    if not sanitized.strip():
        pdf.paragraph("ИИ вернул пустое заключение.", size=9.5)
        return
    for line in sanitized.splitlines():
        stripped = line.strip()
        if not stripped:
            pdf.ln(1)
            continue
        pdf.paragraph(stripped, size=9.5)


def _render_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4: детали анализа в зависимости от типа файла."""
    pdf.section_title(4, "Детали криминалистического анализа")
    if "revisions" in analysis:
        _render_revision_details(pdf, analysis)
        _render_deep_pdf_details(pdf, analysis)
    elif "exif" in analysis:
        _render_image_details(pdf, analysis)
        _render_deep_image_details(pdf, analysis)
    else:
        pdf.paragraph("Детали для данного типа файла недоступны.")


def generate_pdf_report(
    analysis: dict,
    assessment: RiskAssessment,
    llm_report: str | None = None,
) -> bytes:
    """Сформировать PDF-протокол проверки и вернуть его байты.

    Аргументы:
        analysis: результат ``analyze_pdf`` или ``analyze_image``.
        assessment: итоговая оценка риска.
        llm_report: необязательный Markdown-ответ ИИ-аналитика. Если он
            передан, в протокол добавляется раздел 5 с экспертным
            заключением. Параметр необязателен для обратной совместимости.

    Возвращает полное содержимое PDF-файла.
    """
    pdf = _ProtocolPDF()
    pdf.add_page()

    pdf.set_font("DejaVu", "B", 17)
    pdf.set_text_color(20, 45, 90)
    pdf.multi_cell(
        0,
        9,
        "Протокол криминалистической проверки файла",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("DejaVu", "B", 11)
    pdf.multi_cell(
        0,
        6,
        f"Протокол № {_protocol_number(analysis)}",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("DejaVu", "", 9)
    pdf.set_text_color(110, 110, 110)
    pdf.multi_cell(
        0,
        5,
        f"Дата и время формирования: {_generated_at()}",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.multi_cell(
        0,
        5,
        "Автоматизированный анализ структуры, метаданных и визуальных признаков",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_text_color(0, 0, 0)
    pdf.ln(2)

    _render_identification(pdf, analysis)
    _render_assessment(pdf, assessment)
    _render_findings(pdf, assessment)
    _render_details(pdf, analysis)
    if llm_report:
        _render_llm_report(pdf, llm_report)

    if pdf.get_y() > pdf.h - 55:
        pdf.add_page()
    pdf.ln(4)
    pdf.set_draw_color(150, 150, 150)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3)
    pdf.set_font("DejaVu", "B", 9.5)
    pdf.multi_cell(
        0,
        5.5,
        "Дисклеймер",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("DejaVu", "", 8.5)
    pdf.set_text_color(70, 70, 70)
    pdf.multi_cell(
        0,
        5,
        (
            "Настоящий протокол сформирован автоматически и носит методический "
            "и информационный характер. Он не является заключением судебной "
            "экспертизы и не может служить единственным основанием для "
            "юридически значимых выводов. Для принятия решений рекомендуется "
            "проверка оригинала файла, его источника и, при необходимости, "
            "комплексная экспертиза."
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    return bytes(pdf.output())
