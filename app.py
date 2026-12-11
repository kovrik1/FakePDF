"""Веб-интерфейс FakePDF.

Приложение предназначено для первичного лабораторного скрининга
документов и изображений. Оно объединяет уже готовые модули пакета
``fakecheck`` и не выполняет анализ самостоятельно: вся криминалистическая
логика остаётся в отдельных модулях.

Запуск:
    streamlit run app.py

Все данные обрабатываются локально, файлы не отправляются во внешние сети.
"""

from __future__ import annotations

import html
import io
import json
from dataclasses import asdict
from pathlib import Path

import streamlit as st
from PIL import Image
from pypdf import PdfReader

from fakecheck import (
    analyze_image,
    analyze_pdf,
    build_forensic_dossier,
    compare_pdf_revisions,
    compute_hashes,
    detect_file_type,
    evaluate_image_risk,
    evaluate_pdf_risk,
    generate_pdf_report,
    render_pdf_page,
    run_ela,
    run_opencode_forensic_analysis,
)

# Каталог проекта и демонстрационного набора.
PROJECT_ROOT = Path(__file__).resolve().parent
DEMO_DIR = PROJECT_ROOT / "demo_data"
DEFAULT_DEMO_FILE = "02_receipt_forged_incremental.pdf"

# Поддерживаемые расширения для загрузки и демонстрационного набора.
SUPPORTED_EXTENSIONS = {
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".webp",
    ".tiff",
    ".tif",
}

# Растровые типы, которые разбирает ``analyze_image``.
IMAGE_FILE_TYPES = {"jpeg", "png", "webp", "tiff"}

# Расширения, предлагаемые в загрузчике Streamlit.
UPLOAD_EXTENSIONS = ["pdf", "jpg", "jpeg", "png", "webp", "tiff", "tif"]

# Тексты статусного баннера для трёх уровней риска.
STATUS_TITLES = {
    "low": "СТАТУС: ПРИЗНАКОВ МОДИФИКАЦИИ НЕ ВЫЯВЛЕНО",
    "medium": "СТАТУС: ТРЕБУЕТСЯ ДОПОЛНИТЕЛЬНАЯ ПРОВЕРКА",
    "high": "СТАТУС: ВЫЯВЛЕНЫ ПРИЗНАКИ МОДИФИКАЦИИ",
}

STATUS_HINTS = {
    "low": (
        "Структура файла и метаданные не содержат явных признаков правки. "
        "Результат является первичным скринингом, а не заключением эксперта."
    ),
    "medium": (
        "Обнаружены отдельные несоответствия в структуре или метаданных. "
        "Рекомендуется запросить оригинал файла и провести дополнительную проверку."
    ),
    "high": (
        "Совокупность индикаторов указывает на вероятную модификацию. "
        "Рекомендуется сохранить копию файла, зафиксировать хеш-суммы и "
        "передать материалы для комплексной экспертизы."
    ),
}

# Названия уровней критичности индикаторов для бейджей.
SEVERITY_LABELS = {
    "high": "ВЫСОКАЯ",
    "medium": "СРЕДНЯЯ",
    "low": "НИЗКАЯ",
}

# Справочная памятка по стандартам в боковой панели.
STANDARDS_NOTE = """
<div class="fc-sidebar-block">
  <b>Методическая основа</b><br>
  ISO 32000-1 — структура PDF и инкрементальные ревизии;<br>
  NIST SP 800-86 — порядок работы с цифровыми доказательствами;<br>
  RFC 3227 — сбор и обращение с цифровыми данными;<br>
  ELA — визуальный скрининг следов повторного сжатия.
</div>
"""

# Уведомление о локальной обработке данных.
LOCAL_NOTE = """
<div class="fc-sidebar-block">
  <b>Локальная обработка</b><br>
  Файлы обрабатываются локально и не передаются во внешние сети.
  Приложение не сохраняет загруженные документы на диск.
</div>
"""

# Информация об авторах проекта в боковой панели.
AUTHORS_NOTE = """
<div class="fc-sidebar-block">
  <b>Авторы проекта</b><br>
  Rakhat Begimbetov<br>
  Oteu Islam
</div>
"""

# CSS оформления: светлая лабораторная тема, строгие карточки и моноширинные блоки.
_CSS = """
<style>
.stApp, [data-testid="stAppViewContainer"] {
    background-color: #F8FAFC;
}
[data-testid="stSidebar"] {
    background-color: #FFFFFF;
    border-right: 1px solid #CBD5E1;
}
[data-testid="stSidebar"] .block-container {
    padding-top: 1.4rem;
}
.block-container {
    padding-top: 2.2rem;
    padding-bottom: 3rem;
    max-width: 1380px;
}
h1, h2, h3, h4, h5 {
    color: #0F294A;
}
p, li, label, span {
    color: #1E293B;
}
a {
    color: #0F294A;
}
.stDeployButton {
    display: none !important;
}
footer, [data-testid="stFooter"] {
    display: none !important;
}
.fc-kicker {
    color: #475569;
    font-size: 0.72rem;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    font-weight: 600;
    margin-bottom: 0.35rem;
}
.fc-title {
    color: #0F294A;
    font-size: 2.15rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    margin: 0;
    line-height: 1.1;
}
.fc-subtitle {
    color: #475569;
    font-size: 0.98rem;
    margin: 0.35rem 0 0 0;
}
.fc-rule {
    height: 3px;
    background: #0F294A;
    margin: 1rem 0 1.3rem 0;
    border-radius: 1px;
}
.fc-sidebar-title {
    color: #0F294A;
    font-size: 1.4rem;
    font-weight: 800;
    letter-spacing: 0.03em;
    margin-bottom: 0.15rem;
}
.fc-sidebar-subtitle {
    color: #475569;
    font-size: 0.82rem;
    line-height: 1.35;
    margin-bottom: 0.35rem;
}
.fc-sidebar-block {
    background: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-left: 3px solid #0F294A;
    border-radius: 4px;
    padding: 0.65rem 0.75rem;
    font-size: 0.78rem;
    line-height: 1.5;
    color: #334155;
    margin-top: 0.6rem;
}
.fc-sidebar-block b {
    color: #0F294A;
}
.status-banner {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 8px solid #475569;
    border-radius: 6px;
    padding: 0.95rem 1.15rem;
    margin: 0.4rem 0 1.3rem 0;
}
.status-banner.low {
    border-left-color: #15803D;
}
.status-banner.medium {
    border-left-color: #B45309;
}
.status-banner.high {
    border-left-color: #B91C1C;
}
.status-banner.unknown {
    border-left-color: #475569;
}
.status-title {
    color: #0F294A;
    font-size: 0.98rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    margin-bottom: 0.3rem;
}
.status-text {
    color: #334155;
    font-size: 0.85rem;
    line-height: 1.5;
}
.hash-label {
    color: #475569;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    margin-bottom: 0.3rem;
}
.mono-box {
    font-family: "DejaVu Sans Mono", "Consolas", "Courier New", monospace;
    background: #0F294A;
    color: #F8FAFC;
    border: 1px solid #0F294A;
    border-radius: 6px;
    padding: 0.85rem 1rem;
    font-size: 0.9rem;
    line-height: 1.45;
    word-break: break-all;
    letter-spacing: 0.02em;
}
.finding-card {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 4px solid #0F294A;
    border-radius: 6px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.8rem;
}
.finding-card.high {
    border-left-color: #B91C1C;
}
.finding-card.medium {
    border-left-color: #B45309;
}
.finding-card.low {
    border-left-color: #15803D;
}
.finding-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 0.8rem;
}
.finding-title {
    color: #0F294A;
    font-weight: 700;
    font-size: 0.96rem;
    line-height: 1.35;
}
.finding-meta {
    color: #64748B;
    font-size: 0.76rem;
    margin-top: 0.3rem;
    letter-spacing: 0.02em;
}
.finding-desc {
    color: #1E293B;
    font-size: 0.86rem;
    line-height: 1.5;
    margin-top: 0.45rem;
}
.finding-ref {
    color: #0F294A;
    font-size: 0.78rem;
    margin-top: 0.45rem;
}
.badge {
    display: inline-block;
    border-radius: 3px;
    padding: 0.18rem 0.5rem;
    font-size: 0.68rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    white-space: nowrap;
    border: 1px solid transparent;
}
.badge.high {
    background: #FEE2E2;
    color: #991B1B;
    border-color: #FCA5A5;
}
.badge.medium {
    background: #FEF3C7;
    color: #92400E;
    border-color: #FCD34D;
}
.badge.low {
    background: #DCFCE7;
    color: #166534;
    border-color: #86EFAC;
}
.note-box {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 3px solid #64748B;
    border-radius: 4px;
    padding: 0.8rem 1rem;
    color: #334155;
    font-size: 0.85rem;
    line-height: 1.55;
}
.note-box b {
    color: #0F294A;
}
.diff-box {
    font-family: "DejaVu Sans Mono", "Consolas", "Courier New", monospace;
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 4px;
    padding: 0.7rem 0.85rem;
    font-size: 0.8rem;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
    min-height: 2.6rem;
}
.diff-removed {
    border-left: 3px solid #B91C1C;
    color: #7F1D1D;
}
.diff-added {
    border-left: 3px solid #15803D;
    color: #14532D;
}
.diff-empty {
    color: #64748B;
    font-style: italic;
}
[data-testid="stMetric"] {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 0.8rem 0.95rem;
}
[data-testid="stMetricLabel"] {
    color: #475569;
}
[data-testid="stMetricValue"] {
    color: #0F294A;
    font-weight: 700;
}
.stDownloadButton button,
.stButton button {
    background: #0F294A;
    color: #FFFFFF;
    border: 1px solid #0F294A;
    border-radius: 4px;
    font-weight: 600;
}
.stDownloadButton button:hover,
.stButton button:hover {
    background: #163A66;
    color: #FFFFFF;
    border-color: #163A66;
}
.stDownloadButton button p,
.stButton button p {
    color: #FFFFFF;
}
.stTabs [data-baseweb="tab-list"] {
    gap: 0.25rem;
    border-bottom: 1px solid #CBD5E1;
}
.stTabs [data-baseweb="tab"] {
    background: transparent;
    border-radius: 4px 4px 0 0;
    padding: 0.55rem 0.9rem;
    color: #475569;
    font-weight: 600;
}
.stTabs [aria-selected="true"] {
    background: #FFFFFF;
    color: #0F294A;
    border: 1px solid #CBD5E1;
    border-bottom: 2px solid #0F294A;
}
.stTabs [data-baseweb="tab-highlight"] {
    background-color: #0F294A;
}
</style>
"""


def _esc(value: object) -> str:
    """Экранировать произвольное значение для вставки в HTML."""
    return html.escape("" if value is None else str(value), quote=True)


def _esc_or(value: object, default: str = "не указано") -> str:
    """Экранировать значение и подставить текст по умолчанию для пустых полей."""
    if value is None or value == "":
        return default
    return _esc(value)


def _inject_css() -> None:
    """Подключить кастомные стили приложения."""
    st.markdown(_CSS, unsafe_allow_html=True)


def _demo_files() -> list[str]:
    """Вернуть отсортированный список поддерживаемых файлов из ``demo_data``."""
    if not DEMO_DIR.is_dir():
        return []
    return sorted(
        path.name
        for path in DEMO_DIR.iterdir()
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
    )


def _pdf_page_count(pdf_bytes: bytes) -> int:
    """Безопасно определить число страниц PDF; при ошибке вернуть ноль."""
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        return len(reader.pages)
    except Exception:
        return 0


def _preview_pdf(pdf_bytes: bytes, page_index: int = 0) -> Image.Image | None:
    """Отрендерить страницу PDF, вернув ``None`` при ошибке рендера."""
    try:
        return render_pdf_page(pdf_bytes, page_index=page_index)
    except Exception:
        return None


@st.cache_data(show_spinner=False)
def _cached_pdf_analysis(data: bytes, filename: str, run_ai: bool = False) -> dict:
    """Кэшировать глубокий разбор PDF между перерисовками интерфейса."""
    return analyze_pdf(data, filename, deep=True, run_ai=bool(run_ai))


@st.cache_data(show_spinner=False)
def _cached_image_analysis(data: bytes, filename: str, run_ai: bool = False) -> dict:
    """Кэшировать разбор изображения (включая ИИ-детекторы) по настройкам."""
    return analyze_image(data, filename, run_ai=bool(run_ai))


@st.cache_data(show_spinner=False)
def _cached_open_image(data: bytes) -> Image.Image:
    """Открыть изображение один раз и кэшировать его RGB-копию."""
    with Image.open(io.BytesIO(data)) as opened:
        return opened.convert("RGB")


@st.cache_data(show_spinner=False, max_entries=8)
def _cached_ela(data: bytes, quality: int, scale: int) -> tuple[Image.Image, dict]:
    """Пересчитать ELA для выбранных параметров и кэшировать результат."""
    with Image.open(io.BytesIO(data)) as opened:
        return run_ela(opened.convert("RGB"), quality=int(quality), scale=int(scale))


@st.cache_data(show_spinner=False, max_entries=8)
def _cached_compare(rev1_bytes: bytes, rev2_bytes: bytes, page_index: int) -> dict:
    """Кэшировать визуальное сравнение двух ревизий PDF."""
    return compare_pdf_revisions(rev1_bytes, rev2_bytes, page_index=page_index)


# Ключи с бинарными артефактами, которые не должны попадать в JSON.
_BINARY_ARTIFACT_KEYS = {
    "raw_bytes",
    "ela_image",
    "noise_image",
    "ghost_image",
    "copy_move_image",
    "heatmap_image",
    "thumbnail_image",
}


def _json_safe(value: object, key: str = "") -> object:
    """Привести результат анализа к сериализуемому JSON без бинарных данных.

    Полностью пропускаются байты исходного PDF и объекты Pillow, в том
    числе внутри ``embedded_images``, ``metadata["thumbnail_check"]`` и
    ``ai_analysis["trufor"]``. Это гарантирует, что ``json.dumps`` никогда
    не получит ``raw_bytes`` или изображение.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        result: dict[str, object] = {}
        for item_key, item_value in value.items():
            name = str(item_key)
            if name in _BINARY_ARTIFACT_KEYS:
                continue
            result[name] = _json_safe(item_value, name)
        return result
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return f"<двоичные данные: {len(value)} байт>"
    if isinstance(value, Image.Image):
        return f"<изображение: {value.width} x {value.height}>"
    return str(value)


def _protocol_number(analysis: dict) -> str:
    """Повторить логику номера протокола для имени файла загрузки.

    Основная реализация находится в ``report_generator``; здесь нужен
    только идентификатор, чтобы имя скачиваемого PDF совпадало с шапкой.
    """
    hashes = analysis.get("hashes") or {}
    sha256 = str(hashes.get("sha256") or "").strip()
    if len(sha256) >= 8:
        return f"FC-{sha256[:8].upper()}"
    return "FC-00000000"


def _safe_stem(filename: str) -> str:
    """Получить безопасную основу имени файла для скачиваемых документов."""
    stem = Path(filename).stem.strip() or "document"
    cleaned = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in stem)
    return cleaned[:60] or "document"


def _render_sidebar() -> tuple[str | None, bytes | None, str | None, dict]:
    """Нарисовать боковую панель и вернуть выбранный файл и настройки.

    Возвращает кортеж ``(имя_файла, байты, сообщение_об_ошибке, настройки)``.
    Если файл ещё не выбран, имя и байты равны ``None``.
    """
    with st.sidebar:
        st.markdown('<div class="fc-sidebar-title">FakePDF</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="fc-sidebar-subtitle">'
            "Система первичного DFIR-анализа документов"
            "</div>",
            unsafe_allow_html=True,
        )
        st.markdown("---")

        source = st.radio(
            "Источник файла",
            ("Демонстрационный набор", "Загрузка файла"),
            index=0,
            help="Демонстрационный набор содержит заранее подготовленные примеры.",
        )

        filename: str | None = None
        data: bytes | None = None
        error: str | None = None

        if source == "Демонстрационный набор":
            names = _demo_files()
            if not names:
                st.warning(
                    "Каталог demo_data не найден или пуст. "
                    "Запустите scripts/make_demo_data.py."
                )
            else:
                default_index = 0
                if DEFAULT_DEMO_FILE in names:
                    default_index = names.index(DEFAULT_DEMO_FILE)
                selected = st.selectbox(
                    "Файл демонстрационного набора",
                    names,
                    index=default_index,
                )
                filename = selected
                try:
                    data = (DEMO_DIR / selected).read_bytes()
                except Exception as exc:
                    error = f"Не удалось прочитать демонстрационный файл: {exc}"
        else:
            uploaded = st.file_uploader(
                "Выберите файл",
                type=UPLOAD_EXTENSIONS,
                help=(
                    "Поддерживаются PDF, JPEG, PNG, WebP и TIFF. "
                    "Размер файла ограничен настройками Streamlit."
                ),
            )
            if uploaded is not None:
                filename = uploaded.name
                try:
                    data = uploaded.getvalue()
                except Exception as exc:
                    error = f"Не удалось прочитать загруженный файл: {exc}"

        st.markdown("---")
        st.markdown("**Настройки ИИ и глубокого анализа**")
        run_ai_detector = st.checkbox(
            "Локальный нейросетевой детектор правок и ИИ-генерации",
            value=True,
            help=(
                "Запускать локальные нейросетевые модели для поиска правок "
                "и признаков ИИ-генерации на изображениях и картинках из PDF."
            ),
        )
        auto_run_llm = st.checkbox(
            "Автоматически запускать ИИ-аналитик",
            value=False,
            help=(
                "Автоматически отправлять криминалистическое досье "
                "ИИ-аналитику при открытии файла. Без этой галочки анализ "
                "запускается вручную на отдельной вкладке."
            ),
        )
        hide_pdf_text = st.checkbox(
            "Скрывать текст PDF при отправке в ИИ (режим приватности)",
            value=False,
            help=(
                "Не передавать извлечённый текстовый слой PDF в ИИ. "
                "Структурные и мета-признаки при этом сохраняются."
            ),
        )

        st.markdown(STANDARDS_NOTE, unsafe_allow_html=True)
        st.markdown(LOCAL_NOTE, unsafe_allow_html=True)
        st.markdown(AUTHORS_NOTE, unsafe_allow_html=True)

        settings = {
            "run_ai_detector": bool(run_ai_detector),
            "auto_run_llm": bool(auto_run_llm),
            "hide_pdf_text": bool(hide_pdf_text),
        }

    return filename, data, error, settings


def _render_header() -> None:
    """Нарисовать шапку приложения."""
    st.markdown(
        '<div class="fc-kicker">Лабораторный протокол / первичный скрининг</div>',
        unsafe_allow_html=True,
    )
    st.markdown('<h1 class="fc-title">FakePDF</h1>', unsafe_allow_html=True)
    st.markdown(
        '<p class="fc-subtitle">'
        "Криминалистическая проверка документов и изображений"
        "</p>",
        unsafe_allow_html=True,
    )
    st.markdown('<div class="fc-rule"></div>', unsafe_allow_html=True)


def _analyze_file(
    data: bytes, filename: str, run_ai: bool = False
) -> tuple[str, dict | None, object | None, str | None]:
    """Выполнить анализ поддерживаемого файла и вернуть его результат.

    Возвращает кортеж ``(вид, анализ, оценка, ошибка)``. Вид принимает
    значения ``pdf``, ``image`` или ``unsupported``.
    """
    type_info = detect_file_type(data, filename)
    kind = str(type_info.get("file_type") or "unknown")

    if kind == "pdf":
        try:
            analysis = _cached_pdf_analysis(data, filename, bool(run_ai))
            return "pdf", analysis, evaluate_pdf_risk(analysis), None
        except Exception as exc:
            return "pdf", None, None, f"Не удалось разобрать PDF: {exc}"

    if kind in IMAGE_FILE_TYPES:
        try:
            analysis = _cached_image_analysis(data, filename, bool(run_ai))
            return "image", analysis, evaluate_image_risk(analysis), None
        except Exception as exc:
            return "image", None, None, f"Не удалось разобрать изображение: {exc}"

    return "unsupported", None, None, (
        "Тип файла не поддерживается или сигнатура повреждена. "
        "Допустимы PDF, JPEG, PNG, WebP и TIFF."
    )


def _render_status(level: str, score: int) -> None:
    """Показать строгий статус-баннер с левой цветной полосой."""
    safe_level = level if level in STATUS_TITLES else "unknown"
    title = STATUS_TITLES.get(safe_level, "СТАТУС: ТРЕБУЕТСЯ ДОПОЛНИТЕЛЬНАЯ ПРОВЕРКА")
    hint = STATUS_HINTS.get(safe_level, "")
    st.markdown(
        f'<div class="status-banner {safe_level}">'
        f'<div class="status-title">{title}</div>'
        f'<div class="status-text">{hint} Итоговый балл риска: {int(score)} из 100.</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def _render_failure_banner(message: str) -> None:
    """Показать нейтральный баннер для неподдерживаемого или повреждённого файла."""
    st.markdown(
        '<div class="status-banner unknown">'
        '<div class="status-title">СТАТУС: АНАЛИЗ НЕ ВЫПОЛНЕН</div>'
        '<div class="status-text">'
        f"{_esc(message)} Проверьте формат файла и повторите попытку."
        "</div>"
        "</div>",
        unsafe_allow_html=True,
    )


def _render_hash_block(sha256: str) -> None:
    """Показать SHA-256 проверяемого файла в моноширинном блоке."""
    st.markdown(
        '<div class="hash-label">SHA-256 проверяемого файла</div>'
        f'<div class="mono-box">{_esc(sha256)}</div>',
        unsafe_allow_html=True,
    )


def _render_metrics(
    kind: str,
    type_info: dict,
    analysis: dict,
    assessment: object,
) -> None:
    """Показать ряд из четырёх ключевых метрик."""
    score = int(getattr(assessment, "score", 0))
    findings = list(getattr(assessment, "findings", []) or [])

    if kind == "pdf":
        revisions = analysis.get("revisions") or []
        second_value = str(len(revisions))
        second_help = "Количество корректно извлечённых инкрементальных ревизий."
    else:
        info = analysis.get("image_info") or {}
        width = int(info.get("width") or 0)
        height = int(info.get("height") or 0)
        second_value = f"{width} x {height}"
        second_help = "Разрешение изображения в пикселях (ширина x высота)."

    file_type = str(type_info.get("file_type") or "unknown").upper()
    magic_hex = str(type_info.get("magic_hex") or "")
    type_value = f"{file_type} / {magic_hex[:8].upper()}" if magic_hex else file_type
    extension = type_info.get("extension") or "без расширения"
    match_text = (
        "совпадает с сигнатурой"
        if type_info.get("extension_match")
        else "не совпадает с сигнатурой"
    )

    columns = st.columns(4)
    with columns[0]:
        st.metric("Оценка риска (из 100)", f"{score} / 100")
    with columns[1]:
        st.metric(
            "Тип файла и сигнатура",
            type_value,
            help=(
                f"Расширение {extension} {match_text}. "
                f"Полная сигнатура: {magic_hex or 'нет данных'}."
            ),
        )
    with columns[2]:
        st.metric("Ревизий / Разрешение", second_value, help=second_help)
    with columns[3]:
        st.metric("Индикаторов выявлено", str(len(findings)))


def _render_finding_card(finding: object) -> None:
    """Показать один индикатор риска в строгой карточке с бейджем."""
    severity = str(getattr(finding, "severity", "low"))
    safe_severity = severity if severity in SEVERITY_LABELS else "low"
    badge = SEVERITY_LABELS[safe_severity]
    st.markdown(
        f'<div class="finding-card {safe_severity}">'
        '<div class="finding-head">'
        f'<span class="finding-title">{_esc(getattr(finding, "title", ""))}</span>'
        f'<span class="badge {safe_severity}">{badge}</span>'
        "</div>"
        f'<div class="finding-meta">Код: {_esc(getattr(finding, "code", ""))} | '
        f'Вес: {int(getattr(finding, "weight", 0))} | '
        f'Уровень: {badge}</div>'
        f'<div class="finding-desc">{_esc(getattr(finding, "description", ""))}</div>'
        f'<div class="finding-ref">Нормативная ссылка: '
        f'{_esc(getattr(finding, "standard_ref", ""))}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def _render_tab_conclusion(
    analysis: dict,
    assessment: object,
    llm_result: object | None = None,
) -> None:
    """Вкладка 1: перечень индикаторов, краткий ИИ-итог, протокол и дисклеймер."""
    st.subheader("Экспертное заключение")

    verdict = str(getattr(assessment, "verdict", ""))
    summary = str(getattr(assessment, "summary", ""))
    st.markdown(
        f'<div class="note-box"><b>Вердикт:</b> {_esc(verdict)}<br>'
        f"{_esc(summary)}</div>",
        unsafe_allow_html=True,
    )
    st.write("")

    findings = list(getattr(assessment, "findings", []) or [])
    if findings:
        st.markdown("**Выявленные индикаторы**")
        for finding in findings:
            _render_finding_card(finding)
    else:
        st.markdown(
            '<div class="note-box">'
            "<b>Индикаторов модификации не обнаружено.</b> "
            "Структура файла, метаданные и текстовый слой не содержат "
            "признаков, которые методика относит к подозрительным. "
            "Это не исключает подделку, выполненную без изменения структуры."
            "</div>",
            unsafe_allow_html=True,
        )

    if llm_result is not None and getattr(llm_result, "ok", False):
        report_text = str(getattr(llm_result, "markdown_report", "") or "").strip()
        if report_text:
            excerpt = report_text
            if len(excerpt) > 1200:
                excerpt = excerpt[:1200].rstrip() + "…"
            excerpt_html = _esc(excerpt).replace("\n", "<br>")
            st.markdown("**Краткий итог ИИ-аналитика**")
            st.markdown(
                '<div class="note-box">'
                f"{excerpt_html}<br><br>"
                "<b>Полный отчёт и досье — на вкладке "
                "«Полный ИИ-анализ».</b>"
                "</div>",
                unsafe_allow_html=True,
            )
            st.write("")
    elif llm_result is not None and getattr(llm_result, "error", None):
        st.caption(
            "ИИ-анализ выполнялся, но завершился ошибкой: "
            f"{getattr(llm_result, 'error', '')}"
        )

    st.write("")
    llm_report_text = (
        str(getattr(llm_result, "markdown_report", "") or "")
        if llm_result is not None and getattr(llm_result, "ok", False)
        else None
    )
    try:
        report_bytes = generate_pdf_report(
            analysis,
            assessment,
            llm_report=llm_report_text,
        )
    except Exception as exc:
        st.error(f"Не удалось сформировать PDF-протокол: {exc}")
    else:
        st.download_button(
            "Скачать PDF-протокол",
            data=report_bytes,
            file_name=f"fakepdf_protocol_{_protocol_number(analysis)}.pdf",
            mime="application/pdf",
            key="download_pdf_protocol",
        )

    st.markdown(
        '<div class="note-box">'
        "<b>Методический дисклеймер.</b> "
        "Протокол формируется автоматически и носит информационный характер. "
        "Он не является заключением судебной экспертизы и не может служить "
        "единственным основанием для юридически значимых выводов. "
        "Для принятия решений необходимы оригинал файла, сведения о его "
        "происхождении и, при необходимости, комплексная экспертиза."
        "</div>",
        unsafe_allow_html=True,
    )


def _render_revision_table(revisions: list[dict]) -> None:
    """Показать таблицу всех извлечённых ревизий PDF."""
    rows: list[dict] = []
    for revision in revisions:
        metadata = revision.get("metadata") or {}
        sha256 = str(revision.get("sha256") or "")
        rows.append(
            {
                "Ревизия": int(revision.get("revision") or 0),
                "byte_end": int(revision.get("byte_end") or 0),
                "sha256[:16]": sha256[:16],
                "Producer": metadata.get("Producer") or "не указано",
                "Creator": metadata.get("Creator") or "не указано",
                "CreationDate": metadata.get("CreationDate") or "не указано",
                "ModDate": metadata.get("ModDate") or "не указано",
            }
        )
    st.dataframe(rows, hide_index=True, width="stretch")


def _render_text_diff(difference: dict) -> None:
    """Показать удалённые и добавленные строки в двух строгих блоках."""
    removed = list(difference.get("removed_lines") or [])
    added = list(difference.get("added_lines") or [])

    st.markdown("**Текстовый diff первой и последней ревизии**")
    left, right = st.columns(2)
    with left:
        st.caption("Удалённые строки")
        if removed:
            body = "\n".join(f"- {line}" for line in removed)
            st.markdown(
                f'<div class="diff-box diff-removed">{_esc(body)}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<div class="diff-box diff-empty">Удалённых строк нет.</div>',
                unsafe_allow_html=True,
            )
    with right:
        st.caption("Добавленные строки")
        if added:
            body = "\n".join(f"+ {line}" for line in added)
            st.markdown(
                f'<div class="diff-box diff-added">{_esc(body)}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<div class="diff-box diff-empty">Добавленных строк нет.</div>',
                unsafe_allow_html=True,
            )


def _render_single_revision(revision: dict) -> None:
    """Показать превью и текст документа, состоящего из одной ревизии."""
    raw_bytes = revision.get("raw_bytes") or b""
    preview = _preview_pdf(raw_bytes, page_index=0)
    text = str(revision.get("text") or "").strip()

    left, right = st.columns([3, 2])
    with left:
        if preview is not None:
            st.image(preview, caption="Первая страница документа", width="stretch")
        else:
            st.warning("Не удалось отрендерить первую страницу документа.")
    with right:
        st.caption("Извлечённый текстовый слой первой ревизии")
        st.text_area(
            "Текст первой ревизии",
            value=text or "Текстовый слой отсутствует или пуст.",
            height=360,
            disabled=True,
            label_visibility="collapsed",
        )
        st.markdown(
            '<div class="note-box">'
            "В файле найден один маркер <b>%%EOF</b>, поэтому инкрементальных "
            "ревизий не обнаружено. Показан единственный доступный слой "
            "документа. Для проверки истории правок нужен файл, в котором "
            "сохранены предыдущие ревизии."
            "</div>",
            unsafe_allow_html=True,
        )


def _render_visual_comparison(revisions: list[dict]) -> None:
    """Показать визуальное сравнение первой и последней ревизий PDF."""
    rev1_bytes = revisions[0].get("raw_bytes") or b""
    rev2_bytes = revisions[-1].get("raw_bytes") or b""

    page_count = _pdf_page_count(rev2_bytes)
    pages_in_first = _pdf_page_count(rev1_bytes)
    if page_count > 0 and pages_in_first > 0:
        page_count = min(page_count, pages_in_first)

    if page_count > 1:
        page_number = st.selectbox(
            "Номер страницы для визуального сравнения",
            list(range(1, page_count + 1)),
            index=0,
            format_func=lambda number: f"Страница {number}",
        )
    else:
        page_number = 1
    page_index = int(page_number) - 1

    try:
        comparison = _cached_compare(rev1_bytes, rev2_bytes, page_index)
    except Exception as exc:
        st.warning(f"Визуальное сравнение недоступно: {exc}")
        return

    image_columns = st.columns(3)
    with image_columns[0]:
        st.image(
            comparison["img_rev1"],
            caption="Ревизия 1 (исходная)",
            width="stretch",
        )
    with image_columns[1]:
        st.image(
            comparison["img_rev2"],
            caption="Финальная ревизия",
            width="stretch",
        )
    with image_columns[2]:
        st.image(
            comparison["img_diff"],
            caption="Карта различий с красной рамкой",
            width="stretch",
        )

    changed_ratio = float(comparison.get("changed_ratio") or 0.0)
    bbox = comparison.get("bbox")
    if bbox is None:
        bbox_text = "область изменений не обнаружена"
    else:
        bbox_text = (
            f"x1={int(bbox[0])}, y1={int(bbox[1])}, "
            f"x2={int(bbox[2])}, y2={int(bbox[3])}"
        )

    metric_columns = st.columns(2)
    with metric_columns[0]:
        st.metric(
            "Доля изменённых пикселей (changed_ratio)",
            f"{changed_ratio * 100:.3f} %",
            help="Отношение числа изменённых пикселей к общему числу пикселей страницы.",
        )
    with metric_columns[1]:
        st.metric(
            "Область изменений (bbox)",
            bbox_text,
            help="Охватывающий прямоугольник изменённых пикселей в координатах рендера.",
        )

    st.download_button(
        "Скачать восстановленную ревизию 1 (PDF)",
        data=rev1_bytes,
        file_name=f"revision_1_{str(revisions[0].get('sha256') or 'document')[:12]}.pdf",
        mime="application/pdf",
        key="download_revision_one",
    )


def _render_tab_revisions(kind: str, analysis: dict) -> None:
    """Вкладка 2: ревизии PDF, текстовый diff и визуальное сравнение."""
    st.subheader("Анализ ревизий PDF")

    if kind != "pdf":
        st.info(
            "Вкладка предназначена для PDF-документов. Для изображения "
            "используйте вкладку криминалистики изображений."
        )
        return

    revisions = list(analysis.get("revisions") or [])
    st.caption(
        "Каждая ревизия — это состояние файла до очередного маркера %%EOF. "
        "Инкрементальное сохранение оставляет предыдущие версии внутри файла."
    )

    if not revisions:
        st.warning(
            "Ревизии не извлечены: структура PDF повреждена или нестандартна. "
            "Проверьте файл другими средствами."
        )
        return

    _render_revision_table(revisions)

    if len(revisions) < 2:
        st.write("")
        _render_single_revision(revisions[0])
        return

    st.write("")
    difference = (analysis.get("indicators") or {}).get("text_changed_across_revisions")
    if difference:
        _render_text_diff(difference)
    else:
        st.markdown(
            '<div class="note-box">'
            "Текстовый слой первой и последней ревизии совпадает. "
            "Визуальные изменения всё равно могут присутствовать: например, "
            "при перекрытии содержимого графическими элементами."
            "</div>",
            unsafe_allow_html=True,
        )

    st.write("")
    _render_visual_comparison(revisions)


def _render_tab_image(data: bytes, kind: str, analysis: dict) -> None:
    """Вкладка 3: ELA и EXIF для изображений, справка для PDF."""
    st.subheader("Криминалистика изображений (ELA / EXIF)")

    if kind != "image":
        revisions = list(analysis.get("revisions") or [])
        if revisions:
            preview = _preview_pdf(revisions[-1].get("raw_bytes") or b"", page_index=0)
            if preview is not None:
                preview_columns = st.columns([2, 3])
                with preview_columns[0]:
                    st.image(
                        preview,
                        caption="Первая страница PDF",
                        width="stretch",
                    )
        st.markdown(
            '<div class="note-box">'
            "ELA и анализ EXIF применяются к растровым изображениям (JPEG, PNG). "
            "Для PDF доступны анализ ревизий, метаданных и визуальное сравнение "
            "страниц. Чтобы проверить изображение внутри PDF, извлеките его "
            "отдельным инструментом."
            "</div>",
            unsafe_allow_html=True,
        )
        return

    controls = st.columns(2)
    with controls[0]:
        quality = st.slider(
            "JPEG quality",
            min_value=60,
            max_value=98,
            value=90,
            help="Качество повторного сжатия. Разные значения помогают оценить устойчивость карты.",
        )
    with controls[1]:
        brightness_scale = st.slider(
            "Усиление яркости",
            min_value=5,
            max_value=40,
            value=18,
            help="Коэффициент усиления ошибки для наглядности визуальной карты.",
        )

    try:
        ela_image, ela_stats = _cached_ela(data, int(quality), int(brightness_scale))
        original = _cached_open_image(data)
    except Exception as exc:
        st.error(f"Не удалось пересчитать ELA: {exc}")
        return

    image_columns = st.columns(2)
    with image_columns[0]:
        st.image(original, caption="Исходное изображение", width="stretch")
    with image_columns[1]:
        st.image(ela_image, caption="Карта Error Level Analysis", width="stretch")

    metric_columns = st.columns(4)
    with metric_columns[0]:
        st.metric("mean_error", f"{float(ela_stats.get('mean_error') or 0.0):.4f}")
    with metric_columns[1]:
        st.metric("max_error", f"{float(ela_stats.get('max_error') or 0.0):.4f}")
    with metric_columns[2]:
        st.metric("p99_error", f"{float(ela_stats.get('p99_error') or 0.0):.4f}")
    with metric_columns[3]:
        st.metric(
            "high_contrast_ratio",
            f"{float(ela_stats.get('high_contrast_ratio') or 0.0):.4f}",
        )

    exif = analysis.get("exif") or {}
    tags = exif.get("tags") or {}
    st.write("")
    st.markdown("**EXIF-метаданные**")
    if tags:
        rows = [
            {"Тег": str(name), "Значение": str(value)}
            for name, value in tags.items()
        ]
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.caption("Читаемые EXIF-теги не обнаружены.")

    st.markdown(
        '<div class="note-box">'
        "<b>Ограничения ELA.</b> "
        "Метод показывает локальные различия в следах JPEG-сжатия и не "
        "является доказательством подделки. На PNG-скриншотах история "
        "JPEG-сжатия отсутствует, поэтому карта может быть малоинформативной. "
        "Мессенджеры и социальные сети пересжимают изображения и уничтожают "
        "исходные следы. Яркие области карты может давать и обычная текстура "
        "или резкий контраст. Результат следует оценивать вместе с EXIF, "
        "источником файла и другими данными."
        "</div>",
        unsafe_allow_html=True,
    )


def _render_fonts_table(revisions: list[dict]) -> None:
    """Показать шрифты по ревизиям и страницам PDF."""
    st.markdown("**Шрифты по страницам и ревизиям**")
    rows: list[dict] = []
    for revision in revisions:
        page_fonts = revision.get("page_fonts") or []
        if not page_fonts:
            rows.append(
                {
                    "Ревизия": int(revision.get("revision") or 0),
                    "Страница": "нет данных",
                    "Шрифты": "не обнаружены",
                }
            )
            continue
        for page_index, fonts in enumerate(page_fonts, start=1):
            rows.append(
                {
                    "Ревизия": int(revision.get("revision") or 0),
                    "Страница": page_index,
                    "Шрифты": ", ".join(fonts) if fonts else "не обнаружены",
                }
            )
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.caption("Сведения о шрифтах отсутствуют.")


def _render_tab_technical(
    kind: str,
    analysis: dict,
    assessment: object,
    filename: str,
    llm_result: object | None = None,
) -> None:
    """Вкладка 5: полные хеши, структура и технический JSON-отчёт."""
    st.subheader("Технические метаданные и JSON")

    hashes = analysis.get("hashes") or {}
    type_info = analysis.get("file_type") or {}

    st.markdown(
        '<div class="hash-label">SHA-256</div>'
        f'<div class="mono-box">{_esc(hashes.get("sha256"))}</div>',
        unsafe_allow_html=True,
    )
    st.write("")
    st.markdown(
        '<div class="hash-label">MD5</div>'
        f'<div class="mono-box">{_esc(hashes.get("md5"))}</div>',
        unsafe_allow_html=True,
    )

    st.write("")
    basic_rows = [
        {"Параметр": "Имя файла", "Значение": str(filename)},
        {"Параметр": "Размер", "Значение": f"{int(hashes.get('size_bytes') or 0)} байт"},
        {"Параметр": "Определённый тип", "Значение": str(type_info.get("file_type") or "")},
        {"Параметр": "Расширение", "Значение": str(type_info.get("extension") or "отсутствует")},
        {
            "Параметр": "Соответствие расширения сигнатуре",
            "Значение": "да" if type_info.get("extension_match") else "нет",
        },
        {"Параметр": "Сигнатура (hex)", "Значение": str(type_info.get("magic_hex") or "")},
    ]
    if kind == "pdf":
        basic_rows.extend(
            [
                {
                    "Параметр": "Маркеров %%EOF (eof_count)",
                    "Значение": str(analysis.get("eof_count")),
                },
                {
                    "Параметр": "Байт после последнего %%EOF (trailing_bytes)",
                    "Значение": str(analysis.get("trailing_bytes")),
                },
                {
                    "Параметр": "Извлечённых ревизий",
                    "Значение": str(len(analysis.get("revisions") or [])),
                },
            ]
        )
    st.dataframe(basic_rows, hide_index=True, width="stretch")

    if kind == "pdf":
        st.write("")
        revisions = list(analysis.get("revisions") or [])
        if revisions:
            _render_fonts_table(revisions)
        else:
            st.caption("Ревизии не извлечены, сведения о шрифтах недоступны.")
    else:
        info = analysis.get("image_info") or {}
        st.write("")
        st.markdown("**Параметры изображения**")
        info_rows = [
            {"Параметр": "Формат", "Значение": str(info.get("format") or "")},
            {
                "Параметр": "Разрешение",
                "Значение": f"{int(info.get('width') or 0)} x {int(info.get('height') or 0)}",
            },
            {"Параметр": "Цветовой режим", "Значение": str(info.get("mode") or "")},
        ]
        st.dataframe(info_rows, hide_index=True, width="stretch")

        exif = analysis.get("exif") or {}
        st.markdown("**EXIF-метаданные**")
        exif_rows = [
            {"Параметр": "EXIF присутствует", "Значение": "да" if exif.get("has_exif") else "нет"},
            {"Параметр": "Software", "Значение": str(exif.get("software") or "не указано")},
            {
                "Параметр": "Обнаруженные редакторы",
                "Значение": ", ".join(exif.get("detected_editors") or []) or "не обнаружены",
            },
        ]
        st.dataframe(exif_rows, hide_index=True, width="stretch")

        tags = exif.get("tags") or {}
        if tags:
            tag_rows = [
                {"Тег": str(name), "Значение": str(value)}
                for name, value in tags.items()
            ]
            st.dataframe(tag_rows, hide_index=True, width="stretch")
        else:
            st.caption("Читаемые EXIF-теги отсутствуют.")

    payload = {
        "filename": filename,
        "analysis": _json_safe(analysis),
        "assessment": _json_safe(asdict(assessment)),
    }
    if llm_result is not None:
        try:
            llm_payload = _json_safe(asdict(llm_result))
            if isinstance(llm_payload, dict):
                llm_payload.pop("model", None)
                llm_payload.pop("session_id", None)
            payload["llm_analysis"] = llm_payload
        except Exception:
            payload["llm_analysis"] = {
                "ok": bool(getattr(llm_result, "ok", False)),
                "error": str(getattr(llm_result, "error", "") or ""),
            }
    json_bytes = json.dumps(
        payload,
        ensure_ascii=False,
        indent=2,
        default=str,
    ).encode("utf-8")

    st.write("")
    st.download_button(
        "Скачать технический отчёт (JSON)",
        data=json_bytes,
        file_name=f"fakepdf_technical_{_safe_stem(filename)}.json",
        mime="application/json",
        key="download_json_report",
    )


# ---------------------------------------------------------------------------
# Вкладка полного ИИ-анализа
# ---------------------------------------------------------------------------


def _latest_llm_result(sha256: str) -> object | None:
    """Вернуть последний сохранённый результат ИИ для указанного файла."""
    cache = st.session_state.get("llm_cache") or {}
    latest: object | None = None
    for key, entry in cache.items():
        if not isinstance(key, tuple) or not key:
            continue
        if key[0] != sha256:
            continue
        result = entry.get("result") if isinstance(entry, dict) else entry
        if result is not None:
            latest = result
    return latest


def _render_usage(result: object) -> None:
    """Показать длительность, модель и статистику токенов ИИ-анализа."""
    usage = getattr(result, "usage", None) or {}
    try:
        duration = float(getattr(result, "duration_sec", 0.0) or 0.0)
    except (TypeError, ValueError):
        duration = 0.0

    columns = st.columns(4)
    with columns[0]:
        st.metric("Длительность", f"{duration:.1f} с")
    with columns[1]:
        st.metric("Режим", "ИИ-аналитик")
    with columns[2]:
        st.metric(
            "Токены вход / выход",
            f"{usage.get('input', 0)} / {usage.get('output', 0)}",
        )
    with columns[3]:
        st.metric(
            "Статус",
            "Готово" if getattr(result, "ok", False) else "Ошибка",
        )
    with st.expander("Статистика токенов (JSON)"):
        st.json(usage)


def _render_tab_ai(
    kind: str,
    analysis: dict,
    assessment: object,
    sha256: str,
    settings: dict,
) -> object | None:
    """Вкладка 2: полный ИИ-анализ для PDF и картинок."""
    st.subheader("Полный ИИ-анализ")
    st.caption(
        "Работает и для изображений, и для любого PDF-документа. "
        "Досье собирается локально и передаётся ИИ-аналитику в режиме "
        "только для чтения; исходный файл ему недоступен."
    )

    include_text_excerpt = not bool(settings.get("hide_pdf_text"))
    run_ai = bool(settings.get("run_ai_detector"))
    cache = st.session_state.setdefault("llm_cache", {})
    cache_key = (sha256, include_text_excerpt, run_ai)
    entry = cache.get(cache_key)

    clicked = st.button(
        "Запустить полный ИИ-анализ",
        type="primary",
        use_container_width=True,
        key="run_full_llm_analysis",
    )

    auto_run = bool(settings.get("auto_run_llm"))
    if clicked or (auto_run and entry is None):
        with st.spinner(
            "ИИ-аналитик изучает криминалистическое досье…"
        ):
            result = run_opencode_forensic_analysis(
                kind,
                analysis,
                assessment,
                include_text_excerpt=include_text_excerpt,
            )
        cache[cache_key] = {"result": result, "kind": kind}
        st.rerun()

    entry = cache.get(cache_key)
    if entry is None:
        st.info(
            "Нажмите кнопку выше, чтобы получить экспертное заключение ИИ. "
            "Результат кэшируется для этого файла и настроек."
        )
        return None

    result = entry.get("result") if isinstance(entry, dict) else entry
    if not getattr(result, "ok", False):
        st.error(
            "ИИ-анализ не завершён: "
            + str(getattr(result, "error", "неизвестная ошибка"))
        )
        report_text = str(getattr(result, "markdown_report", "") or "").strip()
        if report_text:
            st.markdown(report_text)
        _render_usage(result)
        return result

    st.success("Экспертное заключение получено.")
    st.markdown(str(getattr(result, "markdown_report", "") or ""))
    _render_usage(result)

    with st.expander("Криминалистическое досье (JSON)"):
        try:
            dossier = build_forensic_dossier(
                kind,
                analysis,
                assessment,
                include_text_excerpt=include_text_excerpt,
            )
            st.json(dossier)
        except Exception as exc:
            st.warning(f"Не удалось построить досье: {exc}")

    return result


# ---------------------------------------------------------------------------
# Вкладка углублённого анализа PDF
# ---------------------------------------------------------------------------


def _render_tab_pdf_analysis(kind: str, analysis: dict) -> None:
    """Вкладка 3: ревизии, XMP, whiteout, подписи и встроенные изображения."""
    st.subheader("Анализ PDF (ревизии, XMP, структура)")

    if kind != "pdf":
        st.info(
            "Вкладка предназначена для PDF-документов. Для изображения "
            "используйте вкладку «Криминалистика изображений и ИИ-карты»."
        )
        return

    deep = analysis.get("deep_analysis") or {}
    revisions = list(analysis.get("revisions") or [])
    st.caption(
        "Каждая ревизия — это состояние файла до очередного маркера %%EOF. "
        "Инкрементальное сохранение оставляет предыдущие версии внутри файла."
    )

    if not revisions:
        st.warning(
            "Ревизии не извлечены: структура PDF повреждена или нестандартна. "
            "Углублённые проверки ниже могли выполниться частично."
        )
    else:
        _render_revision_table(revisions)
        if len(revisions) < 2:
            st.write("")
            _render_single_revision(revisions[0])
        else:
            st.write("")
            difference = (analysis.get("indicators") or {}).get(
                "text_changed_across_revisions"
            )
            if difference:
                _render_text_diff(difference)
            else:
                st.markdown(
                    '<div class="note-box">'
                    "Текстовый слой первой и последней ревизии совпадает. "
                    "Визуальные изменения всё равно могут присутствовать: "
                    "например, при перекрытии содержимого графическими элементами."
                    "</div>",
                    unsafe_allow_html=True,
                )
            st.write("")
            _render_visual_comparison(revisions)

    st.write("")
    st.markdown("**XMP vs /Info и история редактирования**")
    info_metadata = deep.get("info_metadata") or {}
    xmp_metadata = deep.get("xmp_metadata") or {}
    comparison_rows = []
    for label, info_key, xmp_key in (
        ("Producer", "Producer", "pdf:Producer"),
        ("Creator / CreatorTool", "Creator", "xmp:CreatorTool"),
        ("CreationDate", "CreationDate", "xmp:CreateDate"),
        ("ModDate / ModifyDate", "ModDate", "xmp:ModifyDate"),
    ):
        comparison_rows.append(
            {
                "Поле": label,
                "/Info": str(info_metadata.get(info_key) or "—"),
                "XMP": str(xmp_metadata.get(xmp_key) or "—"),
            }
        )
    st.dataframe(comparison_rows, hide_index=True, width="stretch")

    mismatches = deep.get("xmp_info_mismatch") or []
    if mismatches:
        st.error("Обнаружены расхождения XMP и /Info")
        st.dataframe(
            [
                {
                    "Поле": str(item.get("field") or ""),
                    "/Info": str(item.get("info") or ""),
                    "XMP": str(item.get("xmp") or ""),
                    "Причина": str(item.get("reason") or ""),
                }
                for item in mismatches
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Расхождений XMP и /Info не обнаружено.")

    xmp_history = deep.get("xmp_history") or []
    if xmp_history:
        st.markdown("**История XMP (xmpMM:History)**")
        st.dataframe(
            [
                {
                    "action": str(item.get("action") or ""),
                    "softwareAgent": str(item.get("softwareAgent") or ""),
                    "when": str(item.get("when") or ""),
                    "changed": str(item.get("changed") or ""),
                }
                for item in xmp_history
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("История XMP отсутствует.")

    st.write("")
    st.markdown("**Перекрытия текста (whiteout) и скрытый текст**")
    whiteouts = deep.get("whiteout_overlays") or []
    if whiteouts:
        st.dataframe(
            [
                {
                    "Страница": item.get("page"),
                    "Область": ", ".join(str(value) for value in (item.get("rect") or [])),
                    "Перекрытый текст": str(item.get("covered_text") or ""),
                    "Доля площади": item.get("area_ratio"),
                    "Заливка": ", ".join(
                        str(value) for value in (item.get("fill") or [])
                    ),
                }
                for item in whiteouts
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Перекрытий текста не обнаружено.")

    hidden_text = deep.get("hidden_text") or []
    if hidden_text:
        st.dataframe(
            [
                {
                    "Страница": item.get("page"),
                    "Текст": str(item.get("text") or ""),
                    "Причина": str(item.get("reason") or ""),
                    "bbox": ", ".join(
                        str(value) for value in (item.get("bbox") or [])
                    ),
                }
                for item in hidden_text
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Скрытый текст не обнаружен.")

    st.write("")
    st.markdown("**Цифровые подписи и ByteRange**")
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
    if signature_list:
        st.dataframe(
            [
                {
                    "Имя": str(item.get("name") or ""),
                    "Дата": str(item.get("date") or ""),
                    "Причина": str(item.get("reason") or ""),
                    "SubFilter": str(item.get("subfilter") or ""),
                    "ByteRange": ", ".join(
                        str(value) for value in (item.get("byte_range") or [])
                    ),
                    "Покрывает весь файл": (
                        "да" if item.get("covers_whole_file") else "нет"
                    ),
                }
                for item in signature_list
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Цифровые подписи не обнаружены.")
    st.metric(
        "Модификация после подписания",
        "да" if post_signature else "нет",
    )

    st.write("")
    st.markdown("**Аннотации и активные элементы безопасности (pdfid)**")
    annotations = deep.get("annotations") or []
    if annotations:
        st.dataframe(
            [
                {
                    "Страница": item.get("page"),
                    "Тип": str(item.get("type") or ""),
                    "Автор": str(item.get("author") or ""),
                    "Содержимое": str(item.get("content") or ""),
                    "Дата": str(item.get("mod_date") or ""),
                }
                for item in annotations
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Подозрительных аннотаций не обнаружено.")

    active_elements = deep.get("active_elements") or {}
    if active_elements:
        st.dataframe(
            [
                {"Элемент": str(key), "Вхождений": value}
                for key, value in active_elements.items()
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Сведения об активных элементах отсутствуют.")

    ocg_layers = deep.get("ocg_layers") or []
    if ocg_layers:
        st.markdown("**Необязательные слои (OCG)**")
        st.dataframe(
            [
                {
                    "xref": item.get("xref"),
                    "Название": str(item.get("name") or ""),
                    "Включён": "да" if item.get("on") else "нет",
                    "usage": str(item.get("usage") or ""),
                }
                for item in ocg_layers
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )

    st.write("")
    st.markdown("**Встроенные изображения и страницы-сканы**")
    embedded_images = deep.get("embedded_images") or []
    embedded_summary = deep.get("embedded_tampering_summary") or {}
    if embedded_summary:
        st.caption(
            f"Проанализировано: {embedded_summary.get('total_analyzed', 0)} · "
            f"подозрительных: {embedded_summary.get('tampered_count', 0)} · "
            f"максимальный балл: {embedded_summary.get('max_risk_score', 0)} из 100"
        )
    if embedded_images:
        st.dataframe(
            [
                {
                    "ID": str(item.get("id") or ""),
                    "Файл": str(item.get("filename") or ""),
                    "Страница": item.get("page"),
                    "Источник": str(item.get("source") or ""),
                    "Размер": f"{item.get('width')}x{item.get('height')}",
                    "SHA-256": str(item.get("sha256") or "")[:16],
                    "Риск": item.get("risk_score"),
                    "Уровень": str(item.get("verdict_level") or ""),
                    "Индикаторы": ", ".join(item.get("findings_summary") or []),
                }
                for item in embedded_images
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("Встроенные изображения и страницы-сканы не извлечены.")


# ---------------------------------------------------------------------------
# Вкладка криминалистики изображений
# ---------------------------------------------------------------------------


def _embedded_image_bytes(pdf_data: bytes, item: dict) -> bytes | None:
    """Извлечь байты встроенного изображения или отрендерить страницу-скан."""
    try:
        source = str(item.get("source") or "")
        if source == "rendered_page":
            page_number = int(item.get("page") or 1)
            image = render_pdf_page(
                pdf_data,
                page_index=max(0, page_number - 1),
                scale=2.0,
            )
            buffer = io.BytesIO()
            image.save(buffer, format="PNG")
            return buffer.getvalue()

        xref = item.get("xref")
        if xref is None:
            return None

        import fitz  # PyMuPDF

        document = fitz.open(stream=pdf_data, filetype="pdf")
        try:
            extracted = document.extract_image(int(xref))
            image_bytes = (
                extracted.get("image") if isinstance(extracted, dict) else None
            )
            if isinstance(image_bytes, (bytes, bytearray)) and image_bytes:
                return bytes(image_bytes)
        finally:
            document.close()
    except Exception:
        return None
    return None


def _format_number(value: object, digits: int = 4) -> str:
    """Отформатировать число для таблиц или вернуть «н/д»."""
    try:
        if value is None:
            return "н/д"
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def _render_image_metadata_tables(analysis: dict) -> None:
    """Показать EXIF, XMP/History, IPTC, ICC, PNG, DQT и C2PA изображения."""
    metadata = analysis.get("metadata") or {}
    exif = analysis.get("exif") or {}

    st.markdown("**EXIF-теги**")
    tags = exif.get("tags") or {}
    if tags:
        st.dataframe(
            [{"Тег": str(key), "Значение": str(value)} for key, value in tags.items()],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("EXIF-теги не обнаружены.")

    st.markdown("**XMP / History**")
    xmp = metadata.get("xmp") or {}
    st.dataframe(
        [
            {"Поле": "present", "Значение": "да" if xmp.get("present") else "нет"},
            {"Поле": "CreatorTool", "Значение": str(xmp.get("creator_tool") or "—")},
            {"Поле": "CreateDate", "Значение": str(xmp.get("create_date") or "—")},
            {"Поле": "ModifyDate", "Значение": str(xmp.get("modify_date") or "—")},
            {"Поле": "MetadataDate", "Значение": str(xmp.get("metadata_date") or "—")},
            {"Поле": "DocumentID", "Значение": str(xmp.get("document_id") or "—")},
            {"Поле": "InstanceID", "Значение": str(xmp.get("instance_id") or "—")},
            {
                "Поле": "Редакторы",
                "Значение": ", ".join(xmp.get("detected_editors") or []) or "—",
            },
            {
                "Поле": "AI-маркеры",
                "Значение": ", ".join(xmp.get("ai_markers") or []) or "—",
            },
        ],
        hide_index=True,
        width="stretch",
    )
    history = xmp.get("history") or []
    if history:
        st.caption(f"Событий истории XMP: {len(history)}")
        st.dataframe(
            [
                {
                    "action": str(item.get("action") or ""),
                    "softwareAgent": str(item.get("software_agent") or ""),
                    "when": str(item.get("when") or ""),
                    "changed": str(item.get("changed") or ""),
                }
                for item in history
                if isinstance(item, dict)
            ],
            hide_index=True,
            width="stretch",
        )

    st.markdown("**IPTC**")
    iptc = metadata.get("iptc") or {}
    if iptc.get("available"):
        st.dataframe(
            [
                {"Тег": str(key), "Значение": str(value)}
                for key, value in (iptc.get("tags") or {}).items()
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("IPTC не обнаружен.")

    st.markdown("**ICC-профиль**")
    icc = metadata.get("icc") or {}
    st.dataframe(
        [
            {
                "Поле": "present",
                "Значение": "да" if icc.get("present") else "нет",
            },
            {"Поле": "description", "Значение": str(icc.get("description") or "—")},
            {
                "Поле": "suspicious_profile",
                "Значение": "да" if icc.get("suspicious_profile") else "нет",
            },
        ],
        hide_index=True,
        width="stretch",
    )

    st.markdown("**PNG-чанки**")
    png_chunks = metadata.get("png_chunks") or {}
    if png_chunks.get("present"):
        st.dataframe(
            [
                {
                    "Ключ": str(key),
                    "Значение": str(value),
                }
                for key, value in (png_chunks.get("text") or {}).items()
            ],
            hide_index=True,
            width="stretch",
        )
        st.caption(
            "Редакторы: "
            + (", ".join(png_chunks.get("detected_editors") or []) or "—")
            + " · AI-маркеры: "
            + (", ".join(png_chunks.get("ai_markers") or []) or "—")
        )
    else:
        st.caption("Текстовые чанки PNG не обнаружены.")

    st.markdown("**JPEG DQT (таблицы квантования)**")
    jpeg_dqt = metadata.get("jpeg_dqt") or {}
    if jpeg_dqt.get("available"):
        st.caption(
            f"Таблиц: {jpeg_dqt.get('table_count')} · "
            f"оценка качества: {jpeg_dqt.get('estimated_quality')} · "
            f"отпечаток: {jpeg_dqt.get('fingerprint')} · "
            f"нестандартные: {'да' if jpeg_dqt.get('non_standard') else 'нет'}"
        )
        per_table = jpeg_dqt.get("per_table") or []
        if per_table:
            st.dataframe(
                [
                    {
                        "table_id": item.get("table_id"),
                        "quality": item.get("quality"),
                        "kind": item.get("kind"),
                        "mean_abs_error": item.get("mean_abs_error"),
                        "non_standard": item.get("non_standard"),
                    }
                    for item in per_table
                    if isinstance(item, dict)
                ],
                hide_index=True,
                width="stretch",
            )
    else:
        st.caption("Таблицы квантования JPEG недоступны.")

    st.markdown("**C2PA**")
    c2pa = metadata.get("c2pa") or {}
    st.dataframe(
        [
            {
                "Поле": "available",
                "Значение": "да" if c2pa.get("available") else "нет",
            },
            {
                "Поле": "has_manifest",
                "Значение": "да" if c2pa.get("has_manifest") else "нет",
            },
            {
                "Поле": "claim_generator",
                "Значение": str(c2pa.get("claim_generator") or "—"),
            },
            {
                "Поле": "ai_generated",
                "Значение": "да" if c2pa.get("ai_generated") else "нет",
            },
        ],
        hide_index=True,
        width="stretch",
    )


def _render_image_dashboard(
    data: bytes | None,
    analysis: dict,
    label: str | None = None,
) -> None:
    """Показать полный визуальный и ИИ-дашборд для одного изображения."""
    if label:
        st.markdown(f"**Объект: {label}**")
    widget_suffix = (label or "main").replace(" ", "_")

    image_info = analysis.get("image_info") or {}
    st.caption(
        f"Формат: {image_info.get('format') or '—'} · "
        f"{image_info.get('width') or 0}×{image_info.get('height') or 0} · "
        f"режим: {image_info.get('mode') or '—'}"
    )

    original_image: Image.Image | None = None
    if data:
        controls = st.columns(2)
        with controls[0]:
            quality = st.slider(
                "JPEG quality",
                min_value=60,
                max_value=98,
                value=90,
                key=f"ela_quality_{widget_suffix}",
                help="Качество повторного сжатия для карты ELA.",
            )
        with controls[1]:
            brightness_scale = st.slider(
                "Усиление яркости",
                min_value=5,
                max_value=40,
                value=18,
                key=f"ela_scale_{widget_suffix}",
                help="Коэффициент усиления ошибки для наглядности.",
            )
        try:
            ela_image, ela_stats = _cached_ela(
                data, int(quality), int(brightness_scale)
            )
            original_image = _cached_open_image(data)
        except Exception as exc:
            st.warning(f"Не удалось пересчитать ELA: {exc}")
            ela_image = analysis.get("ela_image")
            ela_stats = analysis.get("ela_stats") or {}
    else:
        ela_image = analysis.get("ela_image")
        ela_stats = analysis.get("ela_stats") or {}

    image_columns = st.columns(2)
    with image_columns[0]:
        if isinstance(original_image, Image.Image):
            st.image(original_image, caption="Исходное изображение", width="stretch")
        else:
            st.caption("Исходное изображение недоступно для предпросмотра.")
    with image_columns[1]:
        if isinstance(ela_image, Image.Image):
            st.image(ela_image, caption="Карта Error Level Analysis", width="stretch")
        else:
            st.caption("Карта ELA недоступна.")

    ela_metrics = st.columns(4)
    with ela_metrics[0]:
        st.metric("mean_error", _format_number(ela_stats.get("mean_error")))
    with ela_metrics[1]:
        st.metric("max_error", _format_number(ela_stats.get("max_error")))
    with ela_metrics[2]:
        st.metric("p99_error", _format_number(ela_stats.get("p99_error")))
    with ela_metrics[3]:
        st.metric(
            "high_contrast_ratio",
            _format_number(ela_stats.get("high_contrast_ratio")),
        )

    st.markdown("**Шумовой остаток (Noise Residual)**")
    noise_columns = st.columns([2, 3])
    with noise_columns[0]:
        noise_image = analysis.get("noise_image")
        if isinstance(noise_image, Image.Image):
            st.image(noise_image, caption="Карта локального шума", width="stretch")
        else:
            st.caption("Карта шума недоступна.")
    with noise_columns[1]:
        noise_stats = analysis.get("noise_stats") or {}
        st.dataframe(
            [
                {"Показатель": "noise_cv", "Значение": _format_number(noise_stats.get("noise_cv"))},
                {"Показатель": "max_zscore", "Значение": _format_number(noise_stats.get("max_zscore"))},
                {
                    "Показатель": "outlier_block_ratio",
                    "Значение": _format_number(noise_stats.get("outlier_block_ratio")),
                },
                {
                    "Показатель": "anomalous",
                    "Значение": "да" if noise_stats.get("anomalous") else "нет",
                },
            ],
            hide_index=True,
            width="stretch",
        )

    st.markdown("**JPEG Ghost**")
    ghost_columns = st.columns([2, 3])
    with ghost_columns[0]:
        ghost_image = analysis.get("ghost_image")
        if isinstance(ghost_image, Image.Image):
            st.image(ghost_image, caption="Карта JPEG Ghost", width="stretch")
        else:
            st.caption("Карта JPEG Ghost недоступна.")
    with ghost_columns[1]:
        ghost_stats = analysis.get("ghost_stats") or {}
        st.dataframe(
            [
                {"Показатель": "best_quality", "Значение": str(ghost_stats.get("best_quality") or "н/д")},
                {"Показатель": "contrast_ratio", "Значение": _format_number(ghost_stats.get("contrast_ratio"))},
                {"Показатель": "anomaly_score", "Значение": _format_number(ghost_stats.get("anomaly_score"))},
                {
                    "Показатель": "anomalous",
                    "Значение": "да" if ghost_stats.get("anomalous") else "нет",
                },
            ],
            hide_index=True,
            width="stretch",
        )

    st.markdown("**Copy-Move (клонирование)**")
    copy_columns = st.columns([2, 3])
    with copy_columns[0]:
        copy_move_image = analysis.get("copy_move_image")
        if isinstance(copy_move_image, Image.Image):
            st.image(
                copy_move_image,
                caption="Совпадающие области",
                width="stretch",
            )
        else:
            st.caption("Карта copy-move недоступна.")
    with copy_columns[1]:
        copy_move_stats = analysis.get("copy_move_stats") or {}
        st.dataframe(
            [
                {
                    "Показатель": "matched_pairs",
                    "Значение": str(copy_move_stats.get("matched_pairs") or 0),
                },
                {
                    "Показатель": "largest_cluster",
                    "Значение": str(copy_move_stats.get("largest_cluster") or 0),
                },
                {
                    "Показатель": "cluster_count",
                    "Значение": str(copy_move_stats.get("cluster_count") or 0),
                },
                {
                    "Показатель": "anomalous",
                    "Значение": "да" if copy_move_stats.get("anomalous") else "нет",
                },
            ],
            hide_index=True,
            width="stretch",
        )

    ai_analysis = analysis.get("ai_analysis") or {}
    st.markdown("**Нейросетевой детектор локальных правок**")
    trufor = ai_analysis.get("trufor") or {}
    trufor_columns = st.columns([2, 3])
    with trufor_columns[0]:
        heatmap = trufor.get("heatmap_image")
        if isinstance(heatmap, Image.Image):
            st.image(
                heatmap,
                caption="Тепловая карта локальных правок",
                width="stretch",
            )
        else:
            st.caption("Тепловая карта локальных правок недоступна.")
    with trufor_columns[1]:
        st.dataframe(
            [
                {"Показатель": "status", "Значение": str(trufor.get("status") or "—")},
                {
                    "Показатель": "tamper_probability",
                    "Значение": _format_number(trufor.get("tamper_probability")),
                },
                {
                    "Показатель": "edited_area_ratio",
                    "Значение": _format_number(trufor.get("edited_area_ratio")),
                },
                {
                    "Показатель": "suspicious_regions",
                    "Значение": str(len(trufor.get("suspicious_regions") or [])),
                },
                {
                    "Показатель": "duration_sec",
                    "Значение": _format_number(trufor.get("duration_sec"), 2),
                },
                {"Показатель": "error", "Значение": str(trufor.get("error") or "—")},
            ],
            hide_index=True,
            width="stretch",
        )

    st.markdown("**Классификатор ИИ-генерации**")
    ai_generated = ai_analysis.get("ai_generated") or {}
    st.dataframe(
        [
            {"Показатель": "status", "Значение": str(ai_generated.get("status") or "—")},
            {
                "Показатель": "ai_generated_probability",
                "Значение": _format_number(ai_generated.get("ai_generated_probability")),
            },
            {
                "Показатель": "human_probability",
                "Значение": _format_number(ai_generated.get("human_probability")),
            },
            {
                "Показатель": "predicted_label",
                "Значение": str(ai_generated.get("predicted_label") or "—"),
            },
            {"Показатель": "error", "Значение": str(ai_generated.get("error") or "—")},
        ],
        hide_index=True,
        width="stretch",
    )

    st.markdown("**EXIF-миниатюра**")
    metadata = analysis.get("metadata") or {}
    thumbnail = metadata.get("thumbnail_check") or {}
    if thumbnail.get("has_thumbnail"):
        thumbnail_columns = st.columns(2)
        with thumbnail_columns[0]:
            if isinstance(original_image, Image.Image):
                st.image(
                    original_image,
                    caption="Основное изображение",
                    width="stretch",
                )
            else:
                st.caption("Основное изображение недоступно.")
        with thumbnail_columns[1]:
            thumbnail_image = thumbnail.get("thumbnail_image")
            if isinstance(thumbnail_image, Image.Image):
                st.image(
                    thumbnail_image,
                    caption="Встроенная EXIF-миниатюра",
                    width="stretch",
                )
            else:
                st.caption("Миниатюра недоступна.")
        st.metric(
            "Сходство миниатюры",
            _format_number(thumbnail.get("similarity")),
        )
        if thumbnail.get("mismatch"):
            st.warning("Миниатюра не совпадает с основной картинкой.")
    else:
        st.caption("Встроенная EXIF-миниатюра отсутствует.")

    st.write("")
    st.markdown("### Глубокие метаданные")
    _render_image_metadata_tables(analysis)

    st.markdown(
        '<div class="note-box">'
        "<b>Ограничения методов.</b> "
        "ELA, шум, JPEG Ghost и copy-move показывают статистические "
        "аномалии и не являются доказательством подделки. Результаты "
        "нейросетевых детекторов (детектор локальных правок и классификатор "
        "ИИ-генерации) носят вероятностный "
        "характер. Оценивайте их вместе с EXIF/XMP, источником файла и "
        "другими данными."
        "</div>",
        unsafe_allow_html=True,
    )


def _render_tab_image_forensics(kind: str, analysis: dict, data: bytes) -> None:
    """Вкладка 4: криминалистика отдельного изображения или картинок из PDF."""
    st.subheader("Криминалистика изображений и ИИ-карты")

    if kind == "image":
        _render_image_dashboard(data, analysis)
        return

    if kind != "pdf":
        st.info(
            "Вкладка работает для изображений и PDF-документов. "
            "Для данного типа файла визуальный анализ недоступен."
        )
        return

    deep = analysis.get("deep_analysis") or {}
    embedded_images = list(deep.get("embedded_images") or [])
    if not embedded_images:
        st.info(
            "В PDF не найдено извлекаемых изображений или страниц-сканов. "
            "Проверьте вкладку «Анализ PDF (ревизии, XMP, структура)»."
        )
        return

    options: dict[str, dict] = {}
    for index, item in enumerate(embedded_images, start=1):
        if not isinstance(item, dict):
            continue
        label = (
            f"{item.get('id') or index}: {item.get('filename') or 'изображение'} "
            f"(стр. {item.get('page')}, {item.get('source')}, "
            f"риск {item.get('risk_score')})"
        )
        options[label] = item

    if not options:
        st.info("Извлечённые изображения не содержат пригодных данных анализа.")
        return

    selected_label = st.selectbox(
        "Выберите встроенное изображение или страницу-скан",
        list(options.keys()),
        key="pdf_embedded_image_select",
    )
    selected = options[selected_label]

    image_analysis = selected.get("analysis") or {}
    if "error" in image_analysis and "image_info" not in image_analysis:
        st.error(
            "Анализ этого изображения не выполнен: "
            f"{image_analysis.get('error')}"
        )
        return

    image_bytes = _embedded_image_bytes(data, selected)
    if image_bytes is None:
        st.warning(
            "Не удалось повторно извлечь байты изображения. "
            "Показаны заранее рассчитанные карты без интерактивных ползунков."
        )
    _render_image_dashboard(image_bytes, image_analysis, label=selected_label)


def _render_failure_screen(
    filename: str, hashes: dict, type_info: dict, message: str
) -> None:
    """Показать минимальную техническую информацию без падения интерфейса."""
    _render_failure_banner(message)
    st.error(message)
    _render_hash_block(str(hashes.get("sha256") or ""))

    rows = [
        {"Параметр": "Имя файла", "Значение": str(filename)},
        {"Параметр": "Размер", "Значение": f"{int(hashes.get('size_bytes') or 0)} байт"},
        {"Параметр": "MD5", "Значение": str(hashes.get("md5") or "")},
        {"Параметр": "Определённый тип", "Значение": str(type_info.get("file_type") or "")},
        {"Параметр": "Расширение", "Значение": str(type_info.get("extension") or "отсутствует")},
        {"Параметр": "Сигнатура (hex)", "Значение": str(type_info.get("magic_hex") or "")},
    ]
    st.dataframe(rows, hide_index=True, width="stretch")

    payload = {
        "filename": filename,
        "hashes": _json_safe(hashes),
        "file_type": _json_safe(type_info),
        "error": message,
    }
    json_bytes = json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    st.download_button(
        "Скачать сведения о файле (JSON)",
        data=json_bytes,
        file_name=f"fakepdf_basic_{_safe_stem(filename)}.json",
        mime="application/json",
        key="download_json_failure",
    )


def main() -> None:
    """Точка входа Streamlit-приложения."""
    st.set_page_config(
        page_title="FakePDF — Криминалистическая проверка документов",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_css()
    filename, data, load_error, settings = _render_sidebar()
    _render_header()

    if load_error:
        st.error(load_error)
        return

    if filename is None or data is None:
        st.info(
            "Выберите файл в боковой панели: демонстрационный пример или "
            "собственный документ. Поддерживаются PDF, JPEG, PNG, WebP и TIFF."
        )
        return

    hashes = compute_hashes(data)
    type_info = detect_file_type(data, filename)
    kind, analysis, assessment, analysis_error = _analyze_file(
        data,
        filename,
        run_ai=bool(settings.get("run_ai_detector")),
    )

    if analysis_error or analysis is None or assessment is None:
        _render_failure_screen(
            filename,
            hashes,
            type_info,
            analysis_error or "Неизвестная ошибка анализа.",
        )
        return

    level = str(getattr(assessment, "verdict_level", "low"))
    score = int(getattr(assessment, "score", 0))
    sha256 = str((analysis.get("hashes") or {}).get("sha256") or "")

    _render_status(level, score)
    _render_metrics(kind, type_info, analysis, assessment)
    st.write("")
    _render_hash_block(str(hashes.get("sha256") or ""))

    llm_result = _latest_llm_result(sha256)

    st.write("")
    (
        tab_conclusion,
        tab_ai,
        tab_pdf,
        tab_image,
        tab_technical,
    ) = st.tabs(
        [
            "Экспертное заключение",
            "Полный ИИ-анализ",
            "Анализ PDF (ревизии, XMP, структура)",
            "Криминалистика изображений и ИИ-карты",
            "Технические метаданные и JSON",
        ]
    )

    with tab_conclusion:
        _render_tab_conclusion(analysis, assessment, llm_result)
    with tab_ai:
        _render_tab_ai(kind, analysis, assessment, sha256, settings)
    with tab_pdf:
        _render_tab_pdf_analysis(kind, analysis)
    with tab_image:
        _render_tab_image_forensics(kind, analysis, data)
    with tab_technical:
        _render_tab_technical(kind, analysis, assessment, filename, llm_result)


if __name__ == "__main__":
    main()
