"""Формирование PDF-протокола криминалистической проверки.

Отчёт строится на fpdf2 со встроенными TTF-шрифтами DejaVu, которые
поддерживают кириллицу. Длинные технические строки (хеши, имена шрифтов)
переносятся посимвольно, чтобы избежать ошибок разметки.
"""

from __future__ import annotations

from datetime import datetime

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


class _ProtocolPDF(FPDF):
    """Внутренний класс документа с helpers для разделов и полей."""

    def __init__(self) -> None:
        super().__init__(format="A4", unit="mm")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(15, 15, 15)
        self.add_font("DejaVu", "", FONT_REGULAR)
        self.add_font("DejaVu", "B", FONT_BOLD)
        self.set_title("Протокол криминалистической проверки файла")
        self.set_author("FakePDF")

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
        self.cell(0, 5, f"FakePDF | страница {self.page_no()}", align="C")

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


def _render_details(pdf: _ProtocolPDF, analysis: dict) -> None:
    """Раздел 4: детали анализа в зависимости от типа файла."""
    pdf.section_title(4, "Детали криминалистического анализа")
    if "revisions" in analysis:
        _render_revision_details(pdf, analysis)
    elif "exif" in analysis:
        _render_image_details(pdf, analysis)
    else:
        pdf.paragraph("Детали для данного типа файла недоступны.")


def generate_pdf_report(analysis: dict, assessment: RiskAssessment) -> bytes:
    """Сформировать PDF-протокол проверки и вернуть его байты.

    Аргументы:
        analysis: результат ``analyze_pdf`` или ``analyze_image``.
        assessment: итоговая оценка риска.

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
