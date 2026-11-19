"""Генерация демонстрационного набора файлов для FakePDF.

Скрипт создаёт четыре примера в каталоге ``demo_data``:
1. чистый PDF-чек;
2. тот же чек с инкрементальной правкой суммы;
3. пересохранённый чек с признаками редактора и аномалией дат;
4. синтетическое фото чека со вставкой суммы и EXIF-тегом Photoshop.

Все данные синтетические и не содержат реальных персональных сведений.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter
from reportlab.lib.colors import Color, HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_ROOT / "demo_data"

FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")
FONT_REGULAR = FONT_DIR / "DejaVuSans.ttf"
FONT_BOLD = FONT_DIR / "DejaVuSans-Bold.ttf"
FONT_SERIF = FONT_DIR / "DejaVuSerif.ttf"
FONT_MONO = FONT_DIR / "DejaVuSansMono.ttf"

PAGE_WIDTH, PAGE_HEIGHT = A4

# Общие метаданные чистого чека.
CLEAN_CREATION_DATE = "D:20260115120000+00'00'"
CLEAN_MOD_DATE = "D:20260115120000+00'00'"
CLEAN_PRODUCER = "BankReceiptEngine v4.2"

# Координаты строки суммы (совпадают для базового чека и наложения).
AMOUNT_X = 205
AMOUNT_BASELINE = 600


def _register_pdf_fonts() -> None:
    """Зарегистрировать TTF-шрифты DejaVu для reportlab."""
    fonts = {
        "DejaVu": FONT_REGULAR,
        "DejaVu-Bold": FONT_BOLD,
        "DejaVu-Serif": FONT_SERIF,
        "DejaVu-Mono": FONT_MONO,
    }
    for name, path in fonts.items():
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, str(path)))


def _draw_receipt_header(canvas: Canvas, amount: str) -> None:
    """Нарисовать общую шапку и реквизиты чека."""
    canvas.setFillColor(HexColor("#1F3864"))
    canvas.setFont("DejaVu-Bold", 22)
    canvas.drawString(60, 792, "АО Kaspi Bank")

    canvas.setStrokeColor(HexColor("#1F3864"))
    canvas.setLineWidth(1.2)
    canvas.line(60, 778, PAGE_WIDTH - 60, 778)

    canvas.setFillColor(HexColor("#000000"))
    canvas.setFont("DejaVu-Bold", 16)
    canvas.drawString(60, 744, "Квитанция № KZ-884120")

    canvas.setFont("DejaVu", 11)
    canvas.drawString(60, 708, "Дата операции: 15.01.2026 12:00")
    canvas.drawString(60, 688, "Терминал: KZ-TERM-0042")
    canvas.drawString(60, 668, "Статус: УСПЕШНО")

    canvas.setFont("DejaVu", 12)
    canvas.drawString(60, AMOUNT_BASELINE, "Сумма:")
    canvas.setFont("DejaVu-Bold", 22)
    canvas.drawString(AMOUNT_X, AMOUNT_BASELINE, amount)

    canvas.setFont("DejaVu", 11)
    canvas.drawString(60, 548, "Плательщик: ИВАНОВ ИВАН ИВАНОВИЧ")
    canvas.drawString(60, 528, "Получатель: ТОО «Пример Сервис»")
    canvas.drawString(60, 508, "ИИН/БИН: 123456789012")
    canvas.drawString(60, 488, "Назначение: оплата услуг связи")
    canvas.drawString(60, 468, "Комиссия: 0 KZT")

    canvas.setStrokeColor(HexColor("#B0B0B0"))
    canvas.setLineWidth(0.6)
    canvas.line(60, 440, PAGE_WIDTH - 60, 440)

    canvas.setFont("DejaVu", 9)
    canvas.setFillColor(HexColor("#666666"))
    canvas.drawString(60, 420, "Документ сформирован автоматически. Проверьте реквизиты перед оплатой.")
    canvas.drawString(60, 404, "Служба поддержки: 5050")


def _build_base_receipt() -> bytes:
    """Создать исходный PDF-чек и нормализовать его метаданные."""
    _register_pdf_fonts()
    buffer = io.BytesIO()
    canvas = Canvas(buffer, pagesize=A4)
    canvas.setTitle("Квитанция KZ-884120")
    canvas.setAuthor("АО Kaspi Bank")
    canvas.setSubject("Квитанция об оплате")
    _draw_receipt_header(canvas, "5 000 KZT")
    canvas.showPage()
    canvas.save()

    reader = PdfReader(io.BytesIO(buffer.getvalue()))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_metadata(
        {
            "/Title": "Квитанция KZ-884120",
            "/Author": "АО Kaspi Bank",
            "/Subject": "Квитанция об оплате",
            "/Producer": CLEAN_PRODUCER,
            "/Creator": CLEAN_PRODUCER,
            "/CreationDate": CLEAN_CREATION_DATE,
            "/ModDate": CLEAN_MOD_DATE,
        }
    )
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def _build_forged_incremental(original: bytes) -> bytes:
    """Дописать к чистому чеку инкрементальную правку суммы."""
    _register_pdf_fonts()

    overlay_buffer = io.BytesIO()
    overlay_canvas = Canvas(overlay_buffer, pagesize=A4)
    # Белый прямоугольник перекрывает исходное значение суммы.
    overlay_canvas.setFillColor(Color(1, 1, 1))
    overlay_canvas.rect(AMOUNT_X - 8, AMOUNT_BASELINE - 10, 340, 44, stroke=0, fill=1)
    overlay_canvas.setFillColor(Color(0, 0, 0))
    overlay_canvas.setFont("DejaVu-Bold", 22)
    overlay_canvas.drawString(AMOUNT_X, AMOUNT_BASELINE, "150 000 KZT")
    overlay_canvas.showPage()
    overlay_canvas.save()

    overlay_page = PdfReader(io.BytesIO(overlay_buffer.getvalue())).pages[0]

    # Инкрементальный режим требует поток, содержащий исходный PDF.
    stream = io.BytesIO(original)
    writer = PdfWriter(stream, incremental=True)
    writer.pages[0].merge_page(overlay_page)
    writer.add_metadata(
        {
            "/Producer": "iLovePDF",
            "/Creator": "iLovePDF",
            "/CreationDate": CLEAN_CREATION_DATE,
            "/ModDate": "D:20260115130000+00'00'",
        }
    )
    # Пишем в отдельный поток: write_stream сначала копирует исходный PDF
    # из reader, поэтому запись в тот же stream задвоила бы оригинал.
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def _build_rewritten_receipt() -> bytes:
    """Создать пересохранённый чек с тремя семействами шрифтов."""
    _register_pdf_fonts()
    buffer = io.BytesIO()
    canvas = Canvas(buffer, pagesize=A4)
    canvas.setTitle("Квитанция KZ-884120 (копия)")

    canvas.setFillColor(HexColor("#5B2C6F"))
    canvas.setFont("DejaVu-Bold", 22)
    canvas.drawString(60, 792, "АО Kaspi Bank")
    canvas.setStrokeColor(HexColor("#5B2C6F"))
    canvas.line(60, 778, PAGE_WIDTH - 60, 778)

    canvas.setFillColor(HexColor("#000000"))
    canvas.setFont("DejaVu-Serif", 16)
    canvas.drawString(60, 744, "Квитанция № KZ-884120")

    canvas.setFont("DejaVu", 11)
    canvas.drawString(60, 708, "Дата операции: 15.01.2026 12:00")
    canvas.drawString(60, 688, "Статус: УСПЕШНО")

    canvas.setFont("DejaVu-Serif", 12)
    canvas.drawString(60, AMOUNT_BASELINE, "Сумма:")
    canvas.setFont("DejaVu-Bold", 22)
    canvas.drawString(AMOUNT_X, AMOUNT_BASELINE, "150 000 KZT")

    canvas.setFont("DejaVu-Mono", 10)
    canvas.drawString(60, 548, "Плательщик: ИВАНОВ ИВАН ИВАНОВИЧ")
    canvas.drawString(60, 528, "Получатель: ТОО «Пример Сервис»")
    canvas.drawString(60, 508, "ИИН/БИН: 123456789012")
    canvas.drawString(60, 488, "Примечание: документ пересохранён в редакторе")

    canvas.setFont("DejaVu-Mono", 8)
    canvas.setFillColor(HexColor("#666666"))
    canvas.drawString(60, 420, "Копия. Оригинал документа недоступен.")
    canvas.showPage()
    canvas.save()

    reader = PdfReader(io.BytesIO(buffer.getvalue()))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_metadata(
        {
            "/Title": "Квитанция KZ-884120 (копия)",
            "/Producer": "Canva PDF Editor / PDF24",
            "/Creator": "PDF24 Creator",
            "/CreationDate": CLEAN_CREATION_DATE,
            # ModDate на час раньше CreationDate - хронологическая аномалия.
            "/ModDate": "D:20260115110000+00'00'",
        }
    )
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def _make_photo_background(width: int, height: int) -> Image.Image:
    """Создать фон документа с лёгким градиентом, текстурой и шумом."""
    rng = np.random.default_rng(42)
    vertical = np.linspace(0, 1, height, dtype=np.float32)[:, None]
    horizontal = np.linspace(0, 1, width, dtype=np.float32)[None, :]

    base = np.zeros((height, width, 3), dtype=np.float32)
    base[..., 0] = 228 + 10 * vertical + 4 * horizontal
    base[..., 1] = 224 + 8 * vertical + 3 * horizontal
    base[..., 2] = 214 + 6 * vertical + 2 * horizontal

    # Мягкий шум имитирует сенсор камеры и делает сжатие неоднородным.
    noise = rng.normal(0, 3.0, size=(height, width, 3)).astype(np.float32)
    base = np.clip(base + noise, 0, 255)
    return Image.fromarray(base.astype(np.uint8), mode="RGB")


def _load_pil_font(path: Path, size: int) -> ImageFont.FreeTypeFont:
    """Загрузить шрифт Pillow с нужным размером."""
    return ImageFont.truetype(str(path), size=size)


def _draw_photo_receipt(width: int, height: int) -> Image.Image:
    """Нарисовать исходное синтетическое фото чека."""
    image = _make_photo_background(width, height)
    draw = ImageDraw.Draw(image)

    # Светлая область бумаги с небольшой тенью.
    draw.rectangle((40, 70, width - 40, height - 60), fill=(250, 249, 244))
    draw.rectangle((40, 70, width - 40, 118), fill=(238, 236, 228))

    header_font = _load_pil_font(FONT_BOLD, 42)
    title_font = _load_pil_font(FONT_BOLD, 30)
    body_font = _load_pil_font(FONT_REGULAR, 26)
    amount_font = _load_pil_font(FONT_BOLD, 44)
    small_font = _load_pil_font(FONT_REGULAR, 20)

    draw.text((90, 78), "АО Kaspi Bank", font=header_font, fill=(31, 56, 100))
    draw.text((90, 150), "Квитанция № KZ-884120", font=title_font, fill=(0, 0, 0))
    draw.text((90, 205), "Дата операции: 15.01.2026 12:00", font=body_font, fill=(0, 0, 0))
    draw.text((90, 245), "Терминал: KZ-TERM-0042", font=body_font, fill=(0, 0, 0))
    draw.text((90, 285), "Статус: УСПЕШНО", font=body_font, fill=(20, 110, 60))

    draw.text((90, 570), "Сумма:", font=body_font, fill=(0, 0, 0))
    draw.text((300, 560), "5 000 KZT", font=amount_font, fill=(0, 0, 0))

    draw.text((90, 760), "Плательщик: ИВАНОВ ИВАН ИВАНОВИЧ", font=body_font, fill=(0, 0, 0))
    draw.text((90, 805), "Получатель: ТОО «Пример Сервис»", font=body_font, fill=(0, 0, 0))
    draw.text((90, 850), "ИИН/БИН: 123456789012", font=body_font, fill=(0, 0, 0))
    draw.text((90, 895), "Назначение: оплата услуг связи", font=body_font, fill=(0, 0, 0))

    draw.line((90, 960, width - 90, 960), fill=(150, 150, 150), width=2)
    draw.text((90, 980), "Документ сформирован автоматически.", font=small_font, fill=(90, 90, 90))
    draw.text((90, 1010), "Служба поддержки: 5050", font=small_font, fill=(90, 90, 90))
    return image


def _apply_photo_splice(image: Image.Image) -> Image.Image:
    """Наложить на фото чёткую вставку с новой суммой, штрихкодом и штампом."""
    result = image.copy()
    draw = ImageDraw.Draw(result)

    # Имитация свежей вставки: идеально белая область поверх старой суммы.
    draw.rectangle((285, 545, 720, 750), fill=(255, 255, 255))

    amount_font = _load_pil_font(FONT_BOLD, 44)
    draw.text((300, 558), "150 000 KZT", font=amount_font, fill=(0, 0, 0))

    # Контрастный штрихкод создаёт локально неоднородную область сжатия.
    rng = np.random.default_rng(7)
    x = 300
    while x < 515:
        bar_width = int(rng.integers(3, 9))
        bar_height = int(rng.integers(32, 58))
        draw.rectangle((x, 672, x + bar_width, 672 + bar_height), fill=(0, 0, 0))
        x += bar_width + int(rng.integers(3, 9))

    # Насыщенный синий штамп - цветные границы дают заметную ошибку ELA
    # при повторном сжатии, как и у реально вставленного элемента.
    stamp_blue = (0, 70, 180)
    draw.rectangle((545, 658, 715, 738), outline=stamp_blue, width=5)
    stamp_font = _load_pil_font(FONT_BOLD, 22)
    date_font = _load_pil_font(FONT_REGULAR, 16)
    draw.text((558, 668), "ОПЛАЧЕНО", font=stamp_font, fill=stamp_blue)
    draw.text((575, 702), "15.01.2026", font=date_font, fill=stamp_blue)

    draw.rectangle((285, 545, 720, 750), outline=(235, 235, 235), width=2)
    return result


def _build_photo(path: Path) -> None:
    """Создать фото чека: сжатие q70, вставка, финальное сохранение q98."""
    width, height = 800, 1200

    original = _draw_photo_receipt(width, height)
    first_buffer = io.BytesIO()
    original.save(first_buffer, format="JPEG", quality=70, optimize=True)
    first_buffer.seek(0)

    with Image.open(first_buffer) as decoded:
        spliced = _apply_photo_splice(decoded.convert("RGB"))

    exif = Image.Exif()
    exif[0x0131] = "Adobe Photoshop 2025"
    exif[0x0132] = "2026:01:15 12:00:00"
    exif[0x010F] = "SyntheticCamera"
    exif[0x0110] = "SyntheticModel"
    exif[0x0112] = 1

    spliced.save(
        path,
        format="JPEG",
        quality=98,
        subsampling=0,
        exif=exif.tobytes(),
    )


def _write(path: Path, data: bytes) -> None:
    """Записать файл и вывести информационное сообщение."""
    path.write_bytes(data)
    print(f"создан {path.name}: {len(data)} байт")


def main() -> int:
    """Сгенерировать все демонстрационные файлы."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    base_receipt = _build_base_receipt()
    _write(OUTPUT_DIR / "01_receipt_original.pdf", base_receipt)

    forged = _build_forged_incremental(base_receipt)
    _write(OUTPUT_DIR / "02_receipt_forged_incremental.pdf", forged)

    rewritten = _build_rewritten_receipt()
    _write(OUTPUT_DIR / "03_receipt_rewritten_editor.pdf", rewritten)

    _build_photo(OUTPUT_DIR / "04_photo_spliced.jpg")
    print("создан 04_photo_spliced.jpg")

    return 0


if __name__ == "__main__":
    sys.exit(main())
