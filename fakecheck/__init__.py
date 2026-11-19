"""FakePDF - локальный набор инструментов для проверки файлов.

Пакет объединяет три направления анализа:
- PDF: ревизии, метаданные, текстовый слой, шрифты и визуальный diff;
- изображения: EXIF и Error Level Analysis;
- общая оценка риска и формирование PDF-протокола.
"""

from .hashing import compute_hashes, detect_file_type
from .image_forensics import analyze_image, extract_exif_info, run_ela
from .pdf_forensics import analyze_pdf, extract_revisions, parse_pdf_date
from .report_generator import generate_pdf_report
from .scoring import (
    Finding,
    RiskAssessment,
    evaluate_image_risk,
    evaluate_pdf_risk,
)
from .visual_diff import compare_pdf_revisions, render_pdf_page

__all__ = [
    "compute_hashes",
    "detect_file_type",
    "parse_pdf_date",
    "extract_revisions",
    "analyze_pdf",
    "render_pdf_page",
    "compare_pdf_revisions",
    "extract_exif_info",
    "run_ela",
    "analyze_image",
    "Finding",
    "RiskAssessment",
    "evaluate_pdf_risk",
    "evaluate_image_risk",
    "generate_pdf_report",
]
