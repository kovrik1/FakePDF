"""FakePDF - локальный набор инструментов для проверки файлов.

Пакет объединяет несколько направлений анализа:
- PDF: ревизии, метаданные, текстовый слой, шрифты, XMP, подписи,
  скрытые перекрытия, встроенные изображения и визуальный diff;
- изображения: EXIF/XMP/IPTC/ICC/PNG/DQT, ELA, шум, JPEG Ghost,
  copy-move и локальные ИИ-детекторы (TruFor, AI-generation);
- общая оценка риска, формирование PDF-протокола и экспертный
  ИИ-анализ через OpenCode.
"""

from .ai_image_detector import analyze_image_with_ai
from .hashing import compute_hashes, detect_file_type
from .image_forensics import (
    analyze_image,
    extract_exif_info,
    run_copy_move_detection,
    run_ela,
    run_jpeg_ghost,
    run_noise_analysis,
)
from .image_metadata import extract_image_metadata
from .llm_analyst import (
    LLMAnalysisResult,
    build_forensic_dossier,
    run_opencode_forensic_analysis,
)
from .pdf_deep import analyze_pdf_deep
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
    "extract_image_metadata",
    "run_noise_analysis",
    "run_jpeg_ghost",
    "run_copy_move_detection",
    "analyze_image_with_ai",
    "analyze_pdf_deep",
    "LLMAnalysisResult",
    "build_forensic_dossier",
    "run_opencode_forensic_analysis",
    "Finding",
    "RiskAssessment",
    "evaluate_pdf_risk",
    "evaluate_image_risk",
    "generate_pdf_report",
]
