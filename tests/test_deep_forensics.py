"""Углублённые тесты криминалистических модулей FakePDF.

Покрываются:

* определение реального типа WebP/TIFF по сигнатуре;
* расширенные метаданные изображений (XMP, EXIF-миниатюра, PNG-чанки);
* классические методы: шум, JPEG Ghost и copy-move;
* универсальный глубокий анализ PDF (XMP, whiteout, аннотации, встроенные
  изображения и чистые документы);
* безопасный fallback ML-детекторов;
* подготовка досье для LLM-аналитика и разбор NDJSON;
* формирование PDF-протокола с Unicode-текстом.

Запуск:
    .venv/bin/pytest -v tests/test_deep_forensics.py
"""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import numpy as np
import pikepdf
import pymupdf
import pytest
from PIL import Image, ImageDraw, PngImagePlugin
from pypdf import PdfReader
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer

import fakecheck.ai_image_detector as ai_detector
import fakecheck.llm_analyst as llm_analyst
from fakecheck.ai_image_detector import analyze_image_with_ai
from fakecheck.hashing import detect_file_type
from fakecheck.image_forensics import (
    analyze_image,
    run_copy_move_detection,
    run_jpeg_ghost,
    run_noise_analysis,
)
from fakecheck.llm_analyst import (
    build_forensic_dossier,
    parse_opencode_ndjson,
    run_opencode_forensic_analysis,
)
from fakecheck.pdf_deep import analyze_pdf_deep
from fakecheck.pdf_forensics import analyze_pdf
from fakecheck.report_generator import generate_pdf_report
from fakecheck.scoring import evaluate_image_risk, evaluate_pdf_risk

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = PROJECT_ROOT / "demo_data"
ORIGINAL_PDF = DEMO_DIR / "01_receipt_original.pdf"

# Ключи с бинарными/визуальными артефактами, которые досье LLM не содержит.
_FORBIDDEN_KEYS = frozenset(
    {
        "raw_bytes",
        "ela_image",
        "noise_image",
        "ghost_image",
        "copy_move_image",
        "heatmap_image",
        "thumbnail_image",
    }
)


# ---------------------------------------------------------------------------
# Вспомогательные генераторы синтетических файлов
# ---------------------------------------------------------------------------


def _jpeg_bytes(
    image: Image.Image,
    *,
    quality: int = 92,
    exif: bytes | None = None,
) -> bytes:
    """Сохранить PIL-изображение в JPEG и вернуть байты."""
    buffer = io.BytesIO()
    kwargs: dict[str, object] = {"quality": quality}
    if exif is not None:
        kwargs["exif"] = exif
    image.save(buffer, format="JPEG", **kwargs)
    return buffer.getvalue()


def _png_with_text(key: str, value: str) -> bytes:
    """Создать PNG с текстовым чанком (tEXt/iTXt)."""
    image = Image.new("RGB", (128, 128), (100, 150, 200))
    draw = ImageDraw.Draw(image)
    draw.rectangle([16, 16, 112, 112], fill=(180, 140, 90))
    info = PngImagePlugin.PngInfo()
    info.add_text(key, value)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", pnginfo=info)
    return buffer.getvalue()


def _inject_xmp(jpeg_data: bytes, xmp_xml: bytes) -> bytes:
    """Вставить XMP APP1-сегмент сразу после JPEG SOI."""
    namespace = b"http://ns.adobe.com/xap/1.0/\x00"
    payload = namespace + xmp_xml
    segment = b"\xff\xe1" + (len(payload) + 2).to_bytes(2, "big") + payload
    return jpeg_data[:2] + segment + jpeg_data[2:]


def _photoshop_xmp() -> bytes:
    """XMP-пакет с историей xmpMM:History и упоминанием Photoshop."""
    return (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description rdf:about="" '
        b'xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" '
        b'xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#">'
        b"<xmpMM:History><rdf:Seq>"
        b'<rdf:li stEvt:action="saved" '
        b'stEvt:softwareAgent="Adobe Photoshop 25.0" '
        b'stEvt:when="2026-01-01T00:00:00Z"/>'
        b"</rdf:Seq></xmpMM:History>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
    )


def _jpeg_with_xmp() -> bytes:
    """JPEG с внедрённым XMP-пакетом Photoshop."""
    image = Image.new("RGB", (160, 120), (40, 80, 160))
    draw = ImageDraw.Draw(image)
    draw.rectangle([20, 20, 140, 100], fill=(220, 180, 90))
    return _inject_xmp(_jpeg_bytes(image), _photoshop_xmp())


def _jpeg_with_mismatched_thumbnail() -> bytes:
    """JPEG, рядом с EXIF которого лежит сильно отличающаяся миниатюра."""
    main = Image.new("RGB", (240, 180), (15, 25, 45))
    draw = ImageDraw.Draw(main)
    for x in range(0, 240, 20):
        draw.line([(x, 0), (x, 180)], fill=(30, 50, 90), width=3)

    exif = Image.Exif()
    exif[0x010F] = "TestCam"
    exif[0x0110] = "TestCam X"
    exif[0x0131] = "Camera Firmware"
    main_jpeg = _jpeg_bytes(main, exif=exif.tobytes())

    thumbnail = Image.new("RGB", (48, 36), (245, 245, 245))
    thumbnail_buffer = io.BytesIO()
    thumbnail.save(thumbnail_buffer, format="JPEG", quality=85)
    return main_jpeg + thumbnail_buffer.getvalue()


def _jpeg_with_photoshop_exif() -> bytes:
    """JPEG-скан с EXIF Software = Adobe Photoshop."""
    image = Image.new("RGB", (600, 800), (90, 110, 140))
    draw = ImageDraw.Draw(image)
    draw.rectangle([50, 50, 550, 750], fill=(220, 210, 180))
    draw.text((100, 100), "Scanned invoice 5000 KZT", fill=(20, 20, 20))

    exif = Image.Exif()
    exif[0x010F] = "Canon"
    exif[0x0110] = "Canon EOS"
    exif[0x0131] = "Adobe Photoshop 25.0"
    return _jpeg_bytes(image, exif=exif.tobytes())


def _reportlab_pdf(draw_whiteout: bool = False) -> bytes:
    """Одностраничный PDF с текстом и, при необходимости, whiteout."""
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    _, height = A4
    pdf.setFont("Helvetica", 16)
    pdf.drawString(72, height - 130, "Supplier: Original Company LLC")
    pdf.drawString(72, height - 155, "Bank account: 1234567890")
    pdf.setFont("Helvetica", 11)
    pdf.drawString(72, height - 180, "Invoice total: 5000 KZT")
    pdf.drawString(72, height - 200, "Payment due within 14 days")
    if draw_whiteout:
        pdf.setFillColorRGB(1, 1, 1)
        pdf.rect(65, height - 165, 420, 55, stroke=0, fill=1)
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def _pdf_with_info_xmp_mismatch() -> bytes:
    """PDF, где /Info Producer не совпадает с pdf:Producer в XMP."""
    xmp = (
        b'<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description rdf:about="" '
        b'xmlns:pdf="http://ns.adobe.com/pdf/1.3/">'
        b"<pdf:Producer>Adobe Photoshop 25.0</pdf:Producer>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta>"
        b'<?xpacket end="w"?>'
    )
    pdf = pikepdf.open(io.BytesIO(_reportlab_pdf()))
    pdf.docinfo["/Producer"] = "ReportLab PDF Library"
    pdf.Root.Metadata = pdf.make_stream(xmp)
    buffer = io.BytesIO()
    pdf.save(buffer)
    pdf.close()
    return buffer.getvalue()


def _pdf_with_annotation_and_javascript() -> bytes:
    """PDF с аннотацией /FreeText и встроенным /JavaScript."""
    pdf = pikepdf.open(io.BytesIO(_reportlab_pdf()))
    page = pdf.pages[0]
    annotation = pdf.make_indirect(
        pikepdf.Dictionary(
            {
                "/Type": pikepdf.Name("/Annot"),
                "/Subtype": pikepdf.Name("/FreeText"),
                "/Rect": pikepdf.Array([100, 600, 300, 630]),
                "/Contents": pikepdf.String("Reviewer note"),
                "/T": pikepdf.String("Reviewer"),
                "/C": pikepdf.Array([1, 1, 0]),
                "/F": 4,
            }
        )
    )
    page.Annots = pikepdf.Array([annotation])

    script = pdf.make_indirect(
        pikepdf.Dictionary(
            {
                "/S": pikepdf.Name("/JavaScript"),
                "/JS": pikepdf.String("app.alert('hello');"),
            }
        )
    )
    pdf.Root.Names = pikepdf.Dictionary(
        {
            "/JavaScript": pikepdf.Dictionary(
                {"/Names": pikepdf.Array([pikepdf.String("doc"), script])}
            )
        }
    )
    buffer = io.BytesIO()
    pdf.save(buffer)
    pdf.close()
    return buffer.getvalue()


def _scanned_pdf_with_tampered_jpeg() -> bytes:
    """PDF-скан, внутри которого лежит JPEG с EXIF Photoshop."""
    document = pymupdf.open()
    page = document.new_page(width=595, height=842)
    page.insert_image(page.rect, stream=_jpeg_with_photoshop_exif())
    data = document.tobytes()
    document.close()
    return data


def _clean_multipage_pdf() -> bytes:
    """Чистый многостраничный договор, созданный reportlab."""
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title="Service Contract",
        author="Example Corp",
    )
    styles = getSampleStyleSheet()
    story: list[object] = [Paragraph("Service Agreement", styles["Title"]), Spacer(1, 12)]
    for index in range(3):
        story.append(
            Paragraph(
                f"Section {index + 1}. This contract describes the terms of "
                "service, payment schedule, and obligations of both parties.",
                styles["BodyText"],
            )
        )
        story.append(Spacer(1, 6))
        story.append(
            Paragraph(
                "The parties agree to resolve disputes through negotiation "
                "and applicable law.",
                styles["BodyText"],
            )
        )
        if index < 2:
            story.append(PageBreak())
    document.build(story)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# 1. Определение типа файла WebP и TIFF
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "filename", "expected_type", "expected_extension", "expected_match"),
    [
        (
            b"RIFF" + (16).to_bytes(4, "little") + b"WEBP" + b"VP8 " + b"\x00" * 8,
            "image.webp",
            "webp",
            ".webp",
            True,
        ),
        (
            b"RIFF" + (16).to_bytes(4, "little") + b"WEBP" + b"VP8 " + b"\x00" * 8,
            "image.png",
            "webp",
            ".png",
            False,
        ),
        (b"II*\x00" + b"\x08\x00\x00\x00" + b"\x00" * 16, "scan.tiff", "tiff", ".tiff", True),
        (b"II*\x00" + b"\x08\x00\x00\x00" + b"\x00" * 16, "scan.jpg", "tiff", ".jpg", False),
        (b"MM\x00*" + b"\x00\x00\x00\x08" + b"\x00" * 16, "scan.tif", "tiff", ".tif", True),
    ],
)
def test_detect_file_type_webp_and_tiff(
    data: bytes,
    filename: str,
    expected_type: str,
    expected_extension: str,
    expected_match: bool,
) -> None:
    """WebP и TIFF распознаются по magic bytes, расширение сверяется."""
    result = detect_file_type(data, filename)

    assert result["file_type"] == expected_type
    assert result["extension"] == expected_extension
    assert result["extension_match"] is expected_match
    assert result["magic_hex"] == data[:8].hex()


# ---------------------------------------------------------------------------
# 2. Глубокие метаданные изображений и скоринг
# ---------------------------------------------------------------------------


def test_jpeg_xmp_history_photoshop_triggers_risk() -> None:
    """XMP xmpMM:History с Photoshop попадает в metadata и в findings."""
    analysis = analyze_image(_jpeg_with_xmp(), "xmp_history.jpg")
    metadata = analysis["metadata"]

    assert metadata["xmp"]["present"] is True
    assert "Photoshop" in metadata["xmp"]["detected_editors"]
    assert metadata["xmp"]["history"]
    assert metadata["xmp"]["history"][0]["software_agent"] == "Adobe Photoshop 25.0"
    assert metadata["has_xmp_history"] is True

    assessment = evaluate_image_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "xmp_edit_history" in codes


def test_exif_thumbnail_mismatch_triggers_risk() -> None:
    """Сильно отличающаяся EXIF-миниатюра дает exif_thumbnail_mismatch."""
    analysis = analyze_image(
        _jpeg_with_mismatched_thumbnail(), "thumbnail_mismatch.jpg"
    )
    thumbnail = analysis["metadata"]["thumbnail_check"]

    assert thumbnail["has_thumbnail"] is True
    assert thumbnail["similarity"] is not None
    assert float(thumbnail["similarity"]) < 0.72
    assert thumbnail["mismatch"] is True

    assessment = evaluate_image_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "exif_thumbnail_mismatch" in codes


def test_png_parameters_chunk_detected_as_ai_generator() -> None:
    """PNG-чанк parameters (Stable Diffusion) считается AI-маркером."""
    data = _png_with_text(
        "parameters",
        "masterpiece, Stable Diffusion, steps: 30, sampler: Euler",
    )
    analysis = analyze_image(data, "stable_diffusion.png")
    metadata = analysis["metadata"]

    assert metadata["png_chunks"]["present"] is True
    assert "parameters" in metadata["png_chunks"]["text_keys"]
    assert "parameters" in metadata["png_chunks"]["ai_markers"]
    assert "Stable Diffusion" in metadata["png_chunks"]["ai_markers"]
    assert "Stable Diffusion" in metadata["ai_generator_markers"]

    assessment = evaluate_image_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "ai_generator_metadata" in codes


# ---------------------------------------------------------------------------
# 3. Классическая криминалистика изображений
# ---------------------------------------------------------------------------


def _spliced_noise_image() -> Image.Image:
    """Гладкий градиент с вставленным высокошумным патчем."""
    rng = np.random.default_rng(20260101)
    y, x = np.mgrid[0:256, 0:256]
    base = np.stack(
        [
            (x * 0.5 + 30),
            (y * 0.5 + 40),
            np.full_like(x, 90),
        ],
        axis=-1,
    ).astype(np.uint8)
    base[80:160, 90:170] = rng.integers(0, 256, (80, 80, 3), dtype=np.uint8)
    return Image.fromarray(base, mode="RGB")


def test_run_noise_analysis_returns_heatmap_and_stats() -> None:
    """Шумовой анализ возвращает карту исходного размера и статистику."""
    image = _spliced_noise_image()

    heatmap, stats = run_noise_analysis(image, block_size=16)

    assert isinstance(heatmap, Image.Image)
    assert heatmap.size == image.size
    assert isinstance(stats, dict)
    assert set(stats) == {
        "noise_cv",
        "max_zscore",
        "outlier_block_ratio",
        "anomalous",
        "suspicious_bboxes",
    }
    assert stats["noise_cv"] >= 0.0
    assert stats["max_zscore"] >= 0.0
    assert isinstance(stats["suspicious_bboxes"], list)
    assert stats["suspicious_bboxes"]


def test_run_jpeg_ghost_on_double_compressed_image() -> None:
    """JPEG Ghost обрабатывает дважды сжатый файл и возвращает статистику."""
    image = _spliced_noise_image()

    first_pass = io.BytesIO()
    image.save(first_pass, format="JPEG", quality=95)
    first_pass.seek(0)
    with Image.open(first_pass) as opened:
        second_source = opened.convert("RGB")

    second_pass = io.BytesIO()
    second_source.save(second_pass, format="JPEG", quality=60)
    second_pass.seek(0)
    with Image.open(second_pass) as opened:
        double_compressed = opened.convert("RGB")

    ghost_image, stats = run_jpeg_ghost(double_compressed)

    assert isinstance(ghost_image, Image.Image)
    assert ghost_image.size == double_compressed.size
    assert isinstance(stats, dict)
    assert set(stats) == {
        "best_quality",
        "anomaly_score",
        "contrast_ratio",
        "anomalous",
    }
    assert stats["best_quality"] is None or 1 <= int(stats["best_quality"]) <= 100
    assert stats["anomaly_score"] >= 0.0


def test_run_copy_move_detection_on_cloned_texture() -> None:
    """Copy-move на клонированном текстурном фрагменте возвращает аннотацию."""
    rng = np.random.default_rng(4242)
    texture = rng.integers(0, 256, (256, 256, 3), dtype=np.uint8)
    texture[20:100, 20:100] = texture[140:220, 140:220]
    image = Image.fromarray(texture, mode="RGB")

    annotated, stats = run_copy_move_detection(image)

    assert isinstance(annotated, Image.Image)
    assert annotated.size == image.size
    assert isinstance(stats, dict)
    assert set(stats) == {
        "matched_pairs",
        "largest_cluster",
        "cluster_count",
        "anomalous",
    }
    assert stats["matched_pairs"] >= 0
    assert stats["largest_cluster"] >= 0
    assert stats["cluster_count"] >= 0


# ---------------------------------------------------------------------------
# 4. Универсальный глубокий анализ PDF
# ---------------------------------------------------------------------------


def test_pdf_info_xmp_producer_mismatch_is_detected_and_scored() -> None:
    """Расхождение /Info и XMP Producer фиксируется и даёт баллы."""
    data = _pdf_with_info_xmp_mismatch()
    deep = analyze_pdf_deep(data, "mismatch.pdf")

    assert deep["page_count"] == 1
    assert deep["info_metadata"]["Producer"] == "ReportLab PDF Library"
    assert deep["xmp_metadata"]["pdf:Producer"] == "Adobe Photoshop 25.0"
    assert deep["xmp_info_mismatch"]
    mismatch = deep["xmp_info_mismatch"][0]
    assert mismatch["field"] == "Producer"
    assert mismatch["info"] == "ReportLab PDF Library"
    assert mismatch["xmp"] == "Adobe Photoshop 25.0"

    analysis = analyze_pdf(data, "mismatch.pdf")
    assessment = evaluate_pdf_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "xmp_info_mismatch" in codes
    assert assessment.score >= 30


def test_pdf_whiteout_overlay_is_detected_and_scored() -> None:
    """Белый прямоугольник поверх текста даёт whiteout_overlay_detected."""
    data = _reportlab_pdf(draw_whiteout=True)
    deep = analyze_pdf_deep(data, "whiteout.pdf")

    assert deep["page_count"] == 1
    assert deep["whiteout_overlays"]
    whiteout = deep["whiteout_overlays"][0]
    assert whiteout["page"] == 1
    assert "Supplier" in whiteout["covered_text"]
    assert whiteout["fill"] == [1.0, 1.0, 1.0]
    assert whiteout["area_ratio"] < 0.5

    analysis = analyze_pdf(data, "whiteout.pdf")
    assessment = evaluate_pdf_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "whiteout_overlay_detected" in codes
    assert assessment.score >= 40


def test_scanned_pdf_embedded_tampered_jpeg_triggers_risk() -> None:
    """Скан с JPEG, содержащим EXIF Photoshop, помечается как правленый."""
    data = _scanned_pdf_with_tampered_jpeg()
    deep = analyze_pdf_deep(data, "scan.pdf")

    assert deep["document_profile"] == "scanned_image_pdf"
    assert deep["embedded_images"]
    embedded = deep["embedded_images"][0]
    assert embedded["analysis"]["exif"]["software"] == "Adobe Photoshop 25.0"
    assert "Photoshop" in embedded["analysis"]["exif"]["detected_editors"]
    assert embedded["risk_score"] >= 30
    assert embedded["tampered"] is True
    assert deep["embedded_tampering_summary"]["tampered_count"] >= 1
    assert deep["embedded_tampering_summary"]["total_analyzed"] >= 1

    analysis = analyze_pdf(data, "scan.pdf")
    assessment = evaluate_pdf_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "embedded_image_tampering" in codes
    assert assessment.score >= 35


def test_pdf_annotation_and_javascript_are_reported_and_scored() -> None:
    """Аннотация /FreeText и /JavaScript попадают в deep_analysis и скоринг."""
    data = _pdf_with_annotation_and_javascript()
    deep = analyze_pdf_deep(data, "annotated.pdf")

    annotation_types = {item["type"] for item in deep["annotations"]}
    assert "FreeText" in annotation_types
    free_text = next(
        item for item in deep["annotations"] if item["type"] == "FreeText"
    )
    assert free_text["content"] == "Reviewer note"
    assert free_text["author"] == "Reviewer"
    assert deep["active_elements"]["/JavaScript"] >= 1

    analysis = analyze_pdf(data, "annotated.pdf")
    assessment = evaluate_pdf_risk(analysis)
    codes = {finding.code for finding in assessment.findings}
    assert "suspicious_annotations" in codes
    assert "hidden_layers_or_active_content" in codes
    assert assessment.score >= 30


def test_clean_multipage_pdf_has_no_deep_false_positives() -> None:
    """Чистый договор из reportlab имеет низкий риск и пустые deep-разделы."""
    data = _clean_multipage_pdf()
    analysis = analyze_pdf(data, "contract.pdf")
    assessment = evaluate_pdf_risk(analysis)
    deep = analysis["deep_analysis"]

    assert deep is not None
    assert deep["page_count"] == 3
    assert deep["document_profile"] == "digital_native_pdf"
    assert deep["whiteout_overlays"] == []
    assert deep["xmp_info_mismatch"] == []
    assert deep["annotations"] == []
    assert deep["hidden_text"] == []
    assert deep["embedded_tampering_summary"]["tampered_count"] == 0
    assert analysis["indicators"]["whiteout_overlays"] == []
    assert analysis["indicators"]["xmp_info_mismatch"] == []
    assert analysis["indicators"]["embedded_image_tampering"] is False

    codes = {finding.code for finding in assessment.findings}
    assert codes.isdisjoint(
        {
            "whiteout_overlay_detected",
            "xmp_info_mismatch",
            "embedded_image_tampering",
        }
    )
    assert assessment.score < 30
    assert assessment.verdict_level == "low"


def test_original_demo_receipt_stays_clean() -> None:
    """Эталонный чек остаётся без индикаторов и с нулевым баллом."""
    data = ORIGINAL_PDF.read_bytes()
    analysis = analyze_pdf(data, ORIGINAL_PDF.name)
    assessment = evaluate_pdf_risk(analysis)

    assert assessment.score == 0
    assert assessment.findings == []
    assert assessment.verdict_level == "low"


# ---------------------------------------------------------------------------
# 5. AI-детектор изображений: безопасный fallback
# ---------------------------------------------------------------------------


def test_ai_detector_disabled_returns_unavailable() -> None:
    """Отключённые бэкенды дают status=unavailable без исключений."""
    image = Image.new("RGB", (64, 64), (120, 120, 120))

    result = analyze_image_with_ai(
        image,
        enable_trufor=False,
        enable_aigen=False,
    )

    assert result["status"] == "unavailable"
    assert result["summary_verdict"] == "inconclusive"
    assert result["trufor"]["status"] == "unavailable"
    assert result["ai_generated"]["status"] == "unavailable"
    assert result["trufor"]["tamper_probability"] is None
    assert result["ai_generated"]["ai_generated_probability"] is None
    assert result["summary_text"]


def test_ai_detector_missing_weights_is_graceful(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ошибка загрузки весов не выбрасывается наружу, а попадает в status."""
    image = Image.new("RGB", (64, 64), (120, 120, 120))

    def _missing(*args: object, **kwargs: object) -> object:
        raise FileNotFoundError("веса модели не найдены")

    monkeypatch.setattr(ai_detector, "_load_trufor_model", _missing)
    monkeypatch.setattr(ai_detector, "_load_aigen_model", _missing)

    result = analyze_image_with_ai(image)

    assert result["status"] == "unavailable"
    assert result["trufor"]["status"] == "unavailable"
    assert result["ai_generated"]["status"] == "unavailable"
    assert "FileNotFoundError" in result["trufor"]["error"]
    assert "FileNotFoundError" in result["ai_generated"]["error"]


# ---------------------------------------------------------------------------
# 6. LLM-аналитик: досье, приватность и разбор NDJSON
# ---------------------------------------------------------------------------


def _image_analysis_with_binaries() -> dict:
    """Результат analyze_image с искусственными бинарными артефактами."""
    return {
        "filename": "dossier.jpg",
        "hashes": {
            "sha256": "a" * 64,
            "md5": "b" * 32,
            "size_bytes": 1234,
        },
        "file_type": {
            "file_type": "jpeg",
            "extension": ".jpg",
            "extension_match": True,
            "magic_hex": "ffd8ffe0",
        },
        "image_info": {"format": "JPEG", "width": 100, "height": 80, "mode": "RGB"},
        "exif": {"has_exif": True, "software": "Photoshop", "tags": {}},
        "metadata": {
            "xmp": {"present": True, "detected_editors": ["Photoshop"]},
            "thumbnail_check": {
                "has_thumbnail": True,
                "thumbnail_image": Image.new("RGB", (8, 8)),
            },
            "raw_bytes": b"\x00\x01\x02",
        },
        "ela_stats": {"mean_error": 1.0, "max_error": 2.0},
        "noise_stats": {"anomalous": False},
        "ghost_stats": {"anomalous": False},
        "copy_move_stats": {"anomalous": False},
        "ai_analysis": {"status": "skipped"},
        "ela_image": Image.new("RGB", (4, 4)),
        "noise_image": Image.new("L", (4, 4)),
        "ghost_image": Image.new("L", (4, 4)),
        "copy_move_image": Image.new("RGB", (4, 4)),
        "heatmap_image": Image.new("RGB", (4, 4)),
        "thumbnail_image": Image.new("RGB", (4, 4)),
        "raw_bytes": b"%PDF-not-really",
    }


def _pdf_analysis_with_binaries() -> dict:
    """Результат analyze_pdf с искусственными бинарными артефактами."""
    return {
        "filename": "dossier.pdf",
        "hashes": {
            "sha256": "c" * 64,
            "md5": "d" * 32,
            "size_bytes": 4321,
        },
        "file_type": {
            "file_type": "pdf",
            "extension": ".pdf",
            "extension_match": True,
            "magic_hex": "25504446",
        },
        "eof_count": 2,
        "trailing_bytes": 0,
        "indicators": {
            "multiple_revisions": True,
            "text_changed_across_revisions": {
                "removed_lines": ["old value"],
                "added_lines": ["new value"],
            },
        },
        "revisions": [
            {
                "revision": 1,
                "byte_end": 100,
                "sha256": "e" * 64,
                "metadata": {"Producer": "Generator 1"},
                "text": "PRIVATE FIRST REVISION",
                "fonts": ["Arial"],
                "raw_bytes": b"%PDF-1.4 first",
            },
            {
                "revision": 2,
                "byte_end": 200,
                "sha256": "f" * 64,
                "metadata": {"Producer": "Generator 2"},
                "text": "final visible text",
                "fonts": ["Arial", "Times"],
                "raw_bytes": b"%PDF-1.4 final",
                "thumbnail_image": Image.new("RGB", (4, 4)),
            },
        ],
        "deep_analysis": {
            "xmp_history": [],
            "whiteout_overlays": [],
            "embedded_images": [
                {
                    "analysis": {
                        "raw_bytes": b"\xff\xd8\xff",
                        "heatmap_image": Image.new("RGB", (4, 4)),
                        "noise_image": "drop-me",
                    }
                }
            ],
            "raw_bytes": b"%PDF-1.4",
        },
        "ela_image": Image.new("RGB", (4, 4)),
        "noise_image": Image.new("L", (4, 4)),
        "ghost_image": Image.new("L", (4, 4)),
        "copy_move_image": Image.new("RGB", (4, 4)),
        "heatmap_image": Image.new("RGB", (4, 4)),
        "thumbnail_image": Image.new("RGB", (4, 4)),
        "raw_bytes": b"%PDF-1.4",
    }


def _collect_keys(value: object) -> set[str]:
    """Рекурсивно собрать все ключи словарей (в нижнем регистре)."""
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key).lower())
            keys |= _collect_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys |= _collect_keys(item)
    return keys


@pytest.mark.parametrize(
    ("kind", "analysis_factory"),
    [
        ("image", _image_analysis_with_binaries),
        ("pdf", _pdf_analysis_with_binaries),
    ],
)
def test_build_forensic_dossier_strips_binaries(
    kind: str, analysis_factory: object
) -> None:
    """Досье для image и pdf не содержит бинарных и визуальных полей."""
    analysis = analysis_factory()  # type: ignore[operator]
    if kind == "image":
        assessment = evaluate_image_risk(
            {
                "exif": {"has_exif": True, "detected_editors": []},
                "ela_stats": {"high_contrast_ratio": 0.0, "max_error": 0.0},
                "file_type": {"extension_match": True},
            }
        )
    else:
        assessment = evaluate_pdf_risk(
            {"indicators": {}, "file_type": {"extension_match": True}}
        )

    dossier = build_forensic_dossier(kind, analysis, assessment)

    # Досье должно без потерь сериализоваться в JSON.
    rendered = json.dumps(dossier, ensure_ascii=False)
    assert rendered

    assert dossier["kind"] == kind
    assert dossier["filename"] == analysis["filename"]
    assert dossier["hashes"]["sha256"] == analysis["hashes"]["sha256"]
    assert _FORBIDDEN_KEYS.isdisjoint(_collect_keys(dossier))

    if kind == "image":
        assert "image_info" in dossier
        assert "exif" in dossier
        assert dossier["exif"]["xmp"]["present"] is True
    else:
        assert dossier["eof_count"] == 2
        assert dossier["revisions"]
        assert dossier["deep_analysis"]["embedded_images"]


def test_build_forensic_dossier_privacy_omits_pdf_text() -> None:
    """include_text_excerpt=False убирает текст и ставит privacy-флаг."""
    analysis = _pdf_analysis_with_binaries()
    assessment = evaluate_pdf_risk(
        {"indicators": {}, "file_type": {"extension_match": True}}
    )

    dossier = build_forensic_dossier(
        "pdf",
        analysis,
        assessment,
        include_text_excerpt=False,
    )

    for revision in dossier["revisions"]:
        assert revision["text_omitted_by_privacy_setting"] is True
        assert "text" not in revision

    rendered = json.dumps(dossier, ensure_ascii=False)
    assert "final visible text" not in rendered
    assert "PRIVATE FIRST REVISION" not in rendered

    # При разрешённом фрагменте текст последней ревизии присутствует.
    with_text = build_forensic_dossier(
        "pdf",
        analysis,
        assessment,
        include_text_excerpt=True,
    )
    assert with_text["revisions"][-1]["text"] == "final visible text"
    assert with_text["revisions"][0].get("text") is None


def test_parse_opencode_ndjson_text_usage_session_and_errors() -> None:
    """NDJSON-парсер собирает текст, токены, sessionID и ошибки."""
    events = [
        {
            "type": "text",
            "sessionID": "ses_test_123",
            "part": {"type": "text", "text": "Экспертное заключение."},
        },
        {
            "type": "text",
            "part": {"type": "text", "text": "Второй абзац."},
        },
        {
            "type": "step_finish",
            "part": {
                "type": "step_finish",
                "tokens": {
                    "input": 10,
                    "output": 20,
                    "reasoning": 5,
                    "cache": {"read": 3, "write": 2},
                },
                "cost": 0.0015,
            },
        },
        {
            "type": "error",
            "error": {"message": "модель временно недоступна"},
        },
    ]
    stdout_text = "\n".join(json.dumps(event, ensure_ascii=False) for event in events)

    full_text, usage, session_id, errors = parse_opencode_ndjson(stdout_text)

    assert full_text == "Экспертное заключение.\nВторой абзац."
    assert session_id == "ses_test_123"
    assert usage["input"] == 10
    assert usage["output"] == 20
    assert usage["reasoning"] == 5
    assert usage["cache_read"] == 3
    assert usage["cache_write"] == 2
    assert usage["cost"] == pytest.approx(0.0015)
    assert errors == ["модель временно недоступна"]


def test_run_opencode_forensic_analysis_handles_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """subprocess.TimeoutExpired превращается в ok=False без исключения."""
    analysis = _pdf_analysis_with_binaries()
    assessment = evaluate_pdf_risk(
        {"indicators": {}, "file_type": {"extension_match": True}}
    )

    monkeypatch.setattr(
        llm_analyst, "_resolve_opencode_bin", lambda: "/usr/bin/opencode"
    )

    def _timeout(*args: object, **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd="opencode", timeout=1)

    monkeypatch.setattr(llm_analyst.subprocess, "run", _timeout)

    result = run_opencode_forensic_analysis("pdf", analysis, assessment)

    assert result.ok is False
    assert result.markdown_report == ""
    assert result.error is not None
    assert "не ответил" in result.error


def test_run_opencode_forensic_analysis_handles_missing_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FileNotFoundError при запуске opencode превращается в ok=False."""
    analysis = _image_analysis_with_binaries()
    assessment = evaluate_image_risk(
        {
            "exif": {"has_exif": True, "detected_editors": []},
            "ela_stats": {"high_contrast_ratio": 0.0, "max_error": 0.0},
            "file_type": {"extension_match": True},
        }
    )

    monkeypatch.setattr(
        llm_analyst, "_resolve_opencode_bin", lambda: "/usr/bin/opencode"
    )

    def _missing(*args: object, **kwargs: object) -> object:
        raise FileNotFoundError("opencode исчез")

    monkeypatch.setattr(llm_analyst.subprocess, "run", _missing)

    result = run_opencode_forensic_analysis("image", analysis, assessment)

    assert result.ok is False
    assert result.markdown_report == ""
    assert result.error is not None
    assert "opencode" in result.error


# ---------------------------------------------------------------------------
# 7. PDF-протокол с Unicode-ответом LLM
# ---------------------------------------------------------------------------


def test_generate_pdf_report_with_unicode_markdown_and_emoji() -> None:
    """Кириллица, Markdown и эмодзи не ломают генерацию PDF-протокола."""
    analysis = {
        "filename": "unicode.pdf",
        "hashes": {
            "sha256": "a" * 64,
            "md5": "b" * 32,
            "size_bytes": 1024,
        },
        "file_type": {
            "file_type": "pdf",
            "extension": ".pdf",
            "extension_match": True,
            "magic_hex": "255044462d",
        },
    }
    assessment = evaluate_pdf_risk(
        {"indicators": {}, "file_type": {"extension_match": True}}
    )
    llm_report = (
        "# Экспертное заключение\n\n"
        "**Вывод:** документ чистый ✅.\n\n"
        "- Пункт 1: кириллица и «кавычки»\n"
        "- Эмодзи 😀🔥 и стрелка →\n\n"
        "`код` и [ссылка](https://example.com)\n"
        "### Раздел 6. Рекомендации\n"
        "Уникальныйвывод: дальнейшая проверка не требуется."
    )

    report_bytes = generate_pdf_report(analysis, assessment, llm_report)

    assert isinstance(report_bytes, bytes)
    assert report_bytes.startswith(b"%PDF-")
    assert len(report_bytes) > 1000

    reader = PdfReader(io.BytesIO(report_bytes))
    extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Экспертное заключение" in extracted
    assert "документ чистый" in extracted
    assert "кириллица" in extracted
    assert "Уникальныйвывод" in extracted
