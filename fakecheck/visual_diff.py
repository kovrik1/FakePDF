"""Визуальное сравнение ревизий PDF.

Модуль рендерит страницы через PDFium (pypdfium2) и строит карту различий,
чтобы увидеть правки, которые не видны в текстовом слое (например,
перекрытие старого значения белым прямоугольником).
"""

from __future__ import annotations

import numpy as np
import pypdfium2
from PIL import Image, ImageChops, ImageDraw

# Порог, выше которого пиксель считается изменённым.
_PIXEL_THRESHOLD = 20

# Полупрозрачный красный цвет подсветки.
_HIGHLIGHT_COLOR = (255, 0, 0)
_HIGHLIGHT_ALPHA = 0.45


def render_pdf_page(pdf_bytes: bytes, page_index: int = 0, scale: float = 2.0) -> Image.Image:
    """Отрендерить страницу PDF в RGB-изображение.

    Аргументы:
        pdf_bytes: полное содержимое PDF.
        page_index: индекс страницы, начиная с нуля.
        scale: коэффициент масштабирования рендера.

    Исключения:
        ValueError: индекс страницы вне допустимого диапазона.
        TypeError: ``pdf_bytes`` не является байтами.
    """
    if not isinstance(pdf_bytes, (bytes, bytearray)):
        raise TypeError("pdf_bytes должен быть типа bytes")
    if scale <= 0:
        raise ValueError("scale должен быть положительным числом")

    document = pypdfium2.PdfDocument(bytes(pdf_bytes))
    try:
        page_count = len(document)
        if page_index < 0 or page_index >= page_count:
            raise ValueError(
                f"Индекс страницы {page_index} вне диапазона 0..{page_count - 1}"
            )

        page = document[page_index]
        try:
            bitmap = page.render(scale=scale)
            try:
                return bitmap.to_pil().convert("RGB")
            finally:
                # Освобождаем нативную память растрового изображения.
                close_bitmap = getattr(bitmap, "close", None)
                if callable(close_bitmap):
                    close_bitmap()
        finally:
            page.close()
    finally:
        document.close()


def _bbox_from_mask(mask: np.ndarray) -> tuple[int, int, int, int] | None:
    """Вычислить охватывающий прямоугольник истинных пикселей маски."""
    rows, columns = np.nonzero(mask)
    if rows.size == 0:
        return None
    return (
        int(columns.min()),
        int(rows.min()),
        int(columns.max()),
        int(rows.max()),
    )


def _highlight(img: Image.Image, mask: np.ndarray, bbox: tuple[int, int, int, int] | None) -> Image.Image:
    """Наложить полупрозрачную красную подсветку и рамку на копию страницы."""
    result = img.copy()
    if mask.any():
        pixels = np.asarray(result, dtype=np.float32).copy()
        overlay = np.array(_HIGHLIGHT_COLOR, dtype=np.float32)
        pixels[mask] = pixels[mask] * (1.0 - _HIGHLIGHT_ALPHA) + overlay * _HIGHLIGHT_ALPHA
        result = Image.fromarray(np.clip(pixels, 0, 255).astype(np.uint8))

    if bbox is not None:
        draw = ImageDraw.Draw(result)
        draw.rectangle(bbox, outline=_HIGHLIGHT_COLOR, width=3)
    return result


def compare_pdf_revisions(
    rev1_bytes: bytes,
    rev2_bytes: bytes,
    page_index: int = 0,
) -> dict:
    """Сравнить одну и ту же страницу двух ревизий PDF.

    Возвращает изображения обеих ревизий и карту различий, долю изменённых
    пикселей и охватывающий прямоугольник изменений. Вторая страница
    при необходимости приводится к размеру первой.
    """
    img1 = render_pdf_page(rev1_bytes, page_index=page_index)
    img2 = render_pdf_page(rev2_bytes, page_index=page_index)
    if img2.size != img1.size:
        img2 = img2.resize(img1.size, Image.Resampling.LANCZOS)

    diff = ImageChops.difference(img1, img2)
    diff_array = np.asarray(diff, dtype=np.int16)
    # Разница по каналам: пиксель изменён, если изменён хотя бы один канал.
    if diff_array.ndim == 3:
        channel_max = diff_array.max(axis=2)
    else:
        channel_max = diff_array
    mask = channel_max > _PIXEL_THRESHOLD

    changed_ratio = float(mask.mean()) if mask.size else 0.0
    bbox = _bbox_from_mask(mask)
    img_diff = _highlight(img2, mask, bbox)

    return {
        "img_rev1": img1,
        "img_rev2": img2,
        "img_diff": img_diff,
        "changed_ratio": changed_ratio,
        "bbox": bbox,
    }
