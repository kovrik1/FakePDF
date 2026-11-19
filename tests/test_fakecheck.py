"""Тесты пакета FakePDF.

Проверяются как демонстрационные файлы (ожидаемые вердикты и индикаторы),
так и граничные случаи отдельных функций: разбор дат PDF, определение
типа файла по сигнатуре, извлечение ревизий и формирование протокола.

Запуск:
    .venv/bin/pytest -v
"""

from __future__ import annotations

import io
import math
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from PIL import Image
from pypdf import PdfReader

from fakecheck import (
    analyze_image,
    analyze_pdf,
    compare_pdf_revisions,
    compute_hashes,
    detect_file_type,
    evaluate_image_risk,
    evaluate_pdf_risk,
    generate_pdf_report,
    render_pdf_page,
    run_ela,
)
from fakecheck.hashing import compute_hashes as hashing_compute_hashes
from fakecheck.image_forensics import extract_exif_info
from fakecheck.pdf_forensics import extract_revisions, parse_pdf_date

# Корень проекта и каталог с синтетическими демонстрационными файлами.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = PROJECT_ROOT / "demo_data"

ORIGINAL_PDF = DEMO_DIR / "01_receipt_original.pdf"
FORGED_PDF = DEMO_DIR / "02_receipt_forged_incremental.pdf"
REWRITTEN_PDF = DEMO_DIR / "03_receipt_rewritten_editor.pdf"
SPLICED_JPEG = DEMO_DIR / "04_photo_spliced.jpg"


def _read(path: Path) -> bytes:
    """Прочитать демонстрационный файл и проверить его наличие."""
    assert path.is_file(), f"Не найден демонстрационный файл: {path}"
    return path.read_bytes()


def _report_text(report_bytes: bytes) -> str:
    """Извлечь текст из сформированного PDF-протокола."""
    reader = PdfReader(io.BytesIO(report_bytes))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


@pytest.fixture(scope="module")
def original_data() -> bytes:
    """Байты исходного чистого PDF-чека."""
    return _read(ORIGINAL_PDF)


@pytest.fixture(scope="module")
def forged_data() -> bytes:
    """Байты PDF-чека с инкрементальной правкой суммы."""
    return _read(FORGED_PDF)


@pytest.fixture(scope="module")
def rewritten_data() -> bytes:
    """Байты пересохранённого PDF-чека с признаками редактора."""
    return _read(REWRITTEN_PDF)


@pytest.fixture(scope="module")
def photo_data() -> bytes:
    """Байты синтетического JPEG-фото со вставкой."""
    return _read(SPLICED_JPEG)


@pytest.fixture(scope="module")
def original_analysis(original_data: bytes) -> dict:
    """Результат анализа исходного PDF (выполняется один раз на модуль)."""
    return analyze_pdf(original_data, ORIGINAL_PDF.name)


@pytest.fixture(scope="module")
def forged_analysis(forged_data: bytes) -> dict:
    """Результат анализа PDF с инкрементальной правкой."""
    return analyze_pdf(forged_data, FORGED_PDF.name)


@pytest.fixture(scope="module")
def rewritten_analysis(rewritten_data: bytes) -> dict:
    """Результат анализа пересохранённого PDF."""
    return analyze_pdf(rewritten_data, REWRITTEN_PDF.name)


@pytest.fixture(scope="module")
def photo_analysis(photo_data: bytes) -> dict:
    """Результат анализа изображения со вставкой."""
    return analyze_image(photo_data, SPLICED_JPEG.name)


# ---------------------------------------------------------------------------
# Демонстрационные файлы
# ---------------------------------------------------------------------------


def test_original_receipt_is_clean(original_analysis: dict) -> None:
    """Исходный чек: одна ревизия, низкий балл и уровень low."""
    assessment = evaluate_pdf_risk(original_analysis)

    assert assessment.score < 30
    assert assessment.verdict_level == "low"
    assert len(original_analysis["revisions"]) == 1
    assert original_analysis["eof_count"] == 1
    assert assessment.findings == []


def test_forged_incremental_receipt(forged_analysis: dict) -> None:
    """Подделка: две ревизии, разные суммы и высокий балл риска."""
    assessment = evaluate_pdf_risk(forged_analysis)
    revisions = forged_analysis["revisions"]

    assert assessment.score >= 60
    assert assessment.verdict_level == "high"
    assert len(revisions) == 2

    first_text = revisions[0]["text"]
    last_text = revisions[-1]["text"]
    assert "5 000 KZT" in first_text
    assert "150 000 KZT" not in first_text
    assert "150 000 KZT" in last_text

    difference = forged_analysis["indicators"]["text_changed_across_revisions"]
    assert difference is not None
    assert "150 000 KZT" in difference["added_lines"]


def test_forged_incremental_visual_diff(forged_analysis: dict) -> None:
    """Визуальное сравнение находит область изменений на странице."""
    revisions = forged_analysis["revisions"]
    result = compare_pdf_revisions(
        revisions[0]["raw_bytes"],
        revisions[-1]["raw_bytes"],
        page_index=0,
    )

    assert result["changed_ratio"] > 0.0
    assert result["changed_ratio"] < 1.0
    assert result["bbox"] is not None

    # Сумма расположена в верхней половине страницы A4.
    x1, y1, x2, y2 = result["bbox"]
    assert 0 <= x1 < x2
    assert 0 <= y1 < y2
    assert result["img_rev1"].size == result["img_rev2"].size
    assert result["img_diff"].size == result["img_rev1"].size


def test_forged_incremental_protocol(forged_analysis: dict) -> None:
    """PDF-протокол содержит SHA-256 файла и номер протокола FC-..."""
    assessment = evaluate_pdf_risk(forged_analysis)
    report_bytes = generate_pdf_report(forged_analysis, assessment)
    text = _report_text(report_bytes)

    sha256 = forged_analysis["hashes"]["sha256"]
    expected_number = f"FC-{sha256[:8].upper()}"

    assert report_bytes.startswith(b"%PDF-")
    assert sha256 in text
    assert expected_number in text
    assert "Протокол №" in text


def test_rewritten_receipt_risk(rewritten_analysis: dict) -> None:
    """Пересохранённый чек: признаки редактора и балл не ниже 45."""
    assessment = evaluate_pdf_risk(rewritten_analysis)

    assert assessment.score >= 45
    assert any(
        finding.code == "suspicious_editor" for finding in assessment.findings
    )


def test_spliced_photo_analysis(photo_analysis: dict) -> None:
    """Фото: EXIF редактора, рассчитанная статистика ELA и балл не ниже 45."""
    assessment = evaluate_image_risk(photo_analysis)
    exif = photo_analysis["exif"]
    ela_stats = photo_analysis["ela_stats"]

    assert assessment.score >= 45
    assert exif["software"] is not None
    assert "Photoshop" in exif["software"]
    assert "Photoshop" in exif["detected_editors"]
    assert "Software" in exif["tags"]

    for key in ("mean_error", "max_error", "p99_error", "high_contrast_ratio"):
        assert key in ela_stats
        assert math.isfinite(float(ela_stats[key]))

    assert float(ela_stats["mean_error"]) >= 0.0
    assert float(ela_stats["max_error"]) >= float(ela_stats["mean_error"])
    assert photo_analysis["image_info"]["format"] == "JPEG"


def test_spliced_photo_protocol(photo_analysis: dict) -> None:
    """Протокол для изображения формируется и содержит блок ELA."""
    assessment = evaluate_image_risk(photo_analysis)
    report_bytes = generate_pdf_report(photo_analysis, assessment)
    text = _report_text(report_bytes)

    assert report_bytes.startswith(b"%PDF-")
    assert "Статистика ELA" in text
    assert photo_analysis["hashes"]["sha256"] in text
    assert f"FC-{photo_analysis['hashes']['sha256'][:8].upper()}" in text


# ---------------------------------------------------------------------------
# Разбор дат PDF
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_date", "expected"),
    [
        (
            "D:20260115120000+00'00'",
            datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        ),
        (
            "D:20260115120000Z",
            datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        ),
        (
            "D:20260115120000-05'00'",
            datetime(2026, 1, 15, 17, 0, 0, tzinfo=timezone.utc),
        ),
        (
            "D:20260115120000+05'30'",
            datetime(2026, 1, 15, 6, 30, 0, tzinfo=timezone.utc),
        ),
        (
            "20260115120000",
            datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        ),
        (
            "D:20260115",
            datetime(2026, 1, 15, 0, 0, 0, tzinfo=timezone.utc),
        ),
        (
            "D:2026",
            datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        ),
    ],
)
def test_parse_pdf_date_valid(raw_date: str, expected: datetime) -> None:
    """Корректные даты разных форматов приводятся к UTC."""
    assert parse_pdf_date(raw_date) == expected


@pytest.mark.parametrize(
    "raw_date",
    [
        None,
        "",
        "не дата",
        "D:20261340",
        "D:20260230",
        "D:20260115120000+24'00'",
        "D:20260115126000",
        "2026-01-15",
    ],
)
def test_parse_pdf_date_invalid(raw_date: str | None) -> None:
    """Невалидные и неполные значения дают None."""
    assert parse_pdf_date(raw_date) is None


# ---------------------------------------------------------------------------
# Определение типа файла
# ---------------------------------------------------------------------------


def test_detect_file_type_spoofed_extension() -> None:
    """PDF с расширением .jpg определяется как PDF с несовпадением."""
    result = detect_file_type(b"%PDF-1.7\n", "scan.jpg")

    assert result["file_type"] == "pdf"
    assert result["extension"] == ".jpg"
    assert result["extension_match"] is False


def test_detect_file_type_matches() -> None:
    """Реальные JPEG и PNG корректно сопоставляются с расширениями."""
    jpeg = detect_file_type(b"\xff\xd8\xff\xe0" + b"\x00" * 16, "PHOTO.JPEG")
    png = detect_file_type(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16, "image.png")

    assert jpeg["file_type"] == "jpeg"
    assert jpeg["extension_match"] is True
    assert png["file_type"] == "png"
    assert png["extension_match"] is True


def test_detect_file_type_unknown() -> None:
    """Неизвестная сигнатура не считается совпадением."""
    result = detect_file_type(b"plain text", "notes.txt")

    assert result["file_type"] == "unknown"
    assert result["extension_match"] is False
    assert result["magic_hex"] == b"plain te".hex()


# ---------------------------------------------------------------------------
# Извлечение ревизий и повреждённые файлы
# ---------------------------------------------------------------------------


def test_extract_revisions_with_trailing_bytes(original_data: bytes) -> None:
    """Лишние байты после %%EOF не создают новую ревизию."""
    tail = b"\n% trailing comment without eof marker"
    data = original_data + tail

    revisions = extract_revisions(data)
    analysis = analyze_pdf(data, "01_receipt_original.pdf")

    assert len(revisions) == 1
    assert analysis["eof_count"] == 1
    assert analysis["trailing_bytes"] == len(tail)
    assert analysis["indicators"]["trailing_bytes_anomaly"] is True


def test_extract_revisions_corrupted_pdf() -> None:
    """Повреждённый PDF не роняет разбор и не даёт ревизий."""
    data = b"%PDF-1.7\n1 0 obj\n<< broken stream without end"

    revisions = extract_revisions(data)
    analysis = analyze_pdf(data, "broken.pdf")

    assert revisions == []
    assert analysis["eof_count"] == 0
    assert analysis["revisions"] == []
    assert analysis["file_type"]["file_type"] == "pdf"


# ---------------------------------------------------------------------------
# Хеширование, визуальный рендер и ELA
# ---------------------------------------------------------------------------


def test_compute_hashes_known_values() -> None:
    """Контрольные суммы и размер вычисляются по известным значениям."""
    data = b"FakeCheck"
    result = hashing_compute_hashes(data)

    assert result["sha256"] == (
        "02be50ccfcce22e1589bfb520158a6673ded73248bc6ffd5f35c1836ccbb2671"
    )
    assert result["md5"] == "9ac5421ef6e553bb77dba562fa4cfa8b"
    assert result["size_bytes"] == len(data)
    assert compute_hashes(data) == result


def test_render_pdf_page(original_data: bytes) -> None:
    """Рендер страницы возвращает RGB-изображение разумного размера."""
    image = render_pdf_page(original_data, page_index=0, scale=1.0)

    assert isinstance(image, Image.Image)
    assert image.mode == "RGB"
    assert image.width > 0
    assert image.height > 0


def test_render_pdf_page_invalid_index(original_data: bytes) -> None:
    """Неверный индекс страницы даёт ValueError, неверный тип - TypeError."""
    with pytest.raises(ValueError):
        render_pdf_page(original_data, page_index=5)
    with pytest.raises(TypeError):
        render_pdf_page("not bytes", page_index=0)  # type: ignore[arg-type]


def test_compare_identical_revisions(original_analysis: dict) -> None:
    """Сравнение ревизии с самой собой не находит различий."""
    raw = original_analysis["revisions"][0]["raw_bytes"]
    result = compare_pdf_revisions(raw, raw, page_index=0)

    assert result["changed_ratio"] == 0.0
    assert result["bbox"] is None


def test_run_ela_statistics() -> None:
    """ELA возвращает карту того же размера и неотрицательную статистику."""
    image = Image.new("RGB", (48, 32), color=(120, 140, 160))
    ela_image, stats = run_ela(image, quality=90, scale=18)

    assert ela_image.size == image.size
    assert ela_image.mode == "RGB"
    assert set(stats) == {
        "mean_error",
        "max_error",
        "p99_error",
        "high_contrast_ratio",
    }
    assert all(math.isfinite(float(value)) for value in stats.values())
    assert stats["mean_error"] >= 0.0
    assert stats["max_error"] >= stats["mean_error"]


def test_extract_exif_from_photo(photo_data: bytes) -> None:
    """EXIF демонстрационного фото содержит Software и определяется редактор."""
    with Image.open(io.BytesIO(photo_data)) as image:
        exif = extract_exif_info(image)

    assert exif["has_exif"] is True
    assert "Photoshop" in (exif["software"] or "")
    assert "Photoshop" in exif["detected_editors"]


# ---------------------------------------------------------------------------
# Скоринг и протокол
# ---------------------------------------------------------------------------


def test_scoring_empty_analysis_is_low() -> None:
    """Пустой набор индикаторов даёт нулевой балл и уровень low."""
    pdf_assessment = evaluate_pdf_risk(
        {"indicators": {}, "file_type": {"extension_match": True}}
    )
    image_assessment = evaluate_image_risk(
        {
            "exif": {"has_exif": True, "detected_editors": []},
            "ela_stats": {"high_contrast_ratio": 0.0, "max_error": 0.0},
            "file_type": {"extension_match": True},
        }
    )

    assert pdf_assessment.score == 0
    assert pdf_assessment.verdict_level == "low"
    assert pdf_assessment.findings == []
    assert image_assessment.score == 0
    assert image_assessment.verdict_level == "low"


def test_scoring_extension_mismatch_weight() -> None:
    """Несовпадение расширения даёт индикатор среднего уровня весом 20."""
    assessment = evaluate_pdf_risk(
        {
            "indicators": {},
            "file_type": {"file_type": "pdf", "extension": ".jpg", "extension_match": False},
        }
    )

    assert assessment.score == 20
    assert assessment.verdict_level == "low"
    assert len(assessment.findings) == 1
    finding = assessment.findings[0]
    assert finding.code == "extension_mismatch"
    assert finding.weight == 20
    assert finding.severity == "medium"


def test_scoring_is_capped_at_100() -> None:
    """Суммарный балл ограничивается 100 даже при множестве индикаторов."""
    assessment = evaluate_pdf_risk(
        {
            "indicators": {
                "text_changed_across_revisions": {
                    "removed_lines": ["старое"],
                    "added_lines": ["новое"],
                },
                "multiple_revisions": True,
                "producer_changed": {"first": {}, "last": {}},
                "suspicious_editor": ["iLovePDF"],
                "date_anomaly": {"creation_date": "a", "mod_date": "b", "delta_seconds": -1},
                "font_subset_drift": ["Страница 1"],
                "trailing_bytes_anomaly": True,
            },
            "trailing_bytes": 100,
            "file_type": {"file_type": "pdf", "extension": ".jpg", "extension_match": False},
        }
    )

    assert assessment.score == 100
    assert assessment.verdict_level == "high"
    assert len(assessment.findings) == 8


def test_report_header_contains_date(original_analysis: dict) -> None:
    """Шапка протокола содержит номер, дату и время формирования."""
    assessment = evaluate_pdf_risk(original_analysis)
    text = _report_text(generate_pdf_report(original_analysis, assessment))

    assert "Протокол № FC-" in text
    assert "Дата и время формирования:" in text
    assert re.search(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}", text)


def test_report_protocol_fallback_without_hash() -> None:
    """При отсутствии SHA-256 используется безопасный резервный номер."""
    analysis = {
        "filename": "unknown.bin",
        "hashes": {},
        "file_type": {
            "file_type": "unknown",
            "extension": ".bin",
            "extension_match": False,
            "magic_hex": "",
        },
    }
    assessment = evaluate_pdf_risk(
        {"indicators": {}, "file_type": {"extension_match": True}}
    )

    report_bytes = generate_pdf_report(analysis, assessment)
    text = _report_text(report_bytes)

    assert report_bytes.startswith(b"%PDF-")
    assert "FC-00000000" in text
