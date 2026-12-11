"""ИИ-аналитик криминалистического досье FakePDF.

Модуль не выполняет собственный анализ файлов и не обращается к диску.
Он собирает компактное JSON-досье из уже готовых результатов
``analyze_image``/``analyze_pdf`` и передаёт его локальному агенту
OpenCode для получения экспертного заключения на русском языке.

Ключевой принцип безопасности: агент работает строго в режиме чтения
досье. Никакие инструменты, файлы и исходные документы ему не доступны.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any

# Модель по умолчанию можно переопределить переменной окружения, не меняя код.
DEFAULT_FORENSIC_MODEL = os.environ.get(
    "FAKECHECK_OPENCODE_MODEL",
    "opencode-go/subq-savant-1.4-free",
)

# Ключи с бинарными артефактами, которые не должны попадать в текстовое досье.
_FORBIDDEN_KEYS: frozenset[str] = frozenset(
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

# Защитные ограничения, чтобы досье оставалось компактным и сериализуемым.
_MAX_STRING_CHARS = 20_000
_MAX_LIST_ITEMS = 500
_MAX_DEPTH = 16

# Сентинел «значение нужно полностью исключить из результата».
_OMIT = object()

# Заголовки обязательных разделов ответа модели.
_REPORT_HEADINGS: tuple[str, ...] = (
    "## 1. Итоговый вердикт эксперта ИИ",
    "## 2. Анализ метаданных и цифровой истории",
    "## 3. Визуальная, шумовая и ИИ-криминалистика",
    "## 4. Структурный и смысловой анализ документа",
    "## 5. Оценка возможных ложных срабатываний",
    "## 6. Практические рекомендации",
)


@dataclass
class LLMAnalysisResult:
    """Результат вызова ИИ-аналитика OpenCode.

    Атрибуты:
        ok: Успешно ли получено непустое заключение.
        model: Идентификатор использованной модели.
        markdown_report: Текст ответа модели в формате Markdown.
        duration_sec: Длительность вызова в секундах.
        usage: Накопленная статистика токенов и стоимость запроса.
        session_id: Идентификатор сессии OpenCode, если он был получен.
        error: Понятное человеку описание ошибки или ``None``.
    """

    ok: bool
    model: str
    markdown_report: str
    duration_sec: float
    usage: dict[str, Any]
    session_id: str = ""
    error: str | None = None


def _resolve_opencode_bin() -> str:
    """Найти исполняемый файл ``opencode`` в стандартных местах.

    Сначала используется ``PATH``, затем пользовательские каталоги
    ``~/.local/bin`` и ``~/.bun/bin``. Если бинарник не найден, возбуждается
    ``FileNotFoundError`` с инструкцией по установке.
    """
    found = shutil.which("opencode")
    if found:
        return found

    candidates = (
        Path.home() / ".local/bin/opencode",
        Path.home() / ".bun/bin/opencode",
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    checked = ", ".join(str(path) for path in candidates)
    raise FileNotFoundError(
        "Не удалось найти исполняемый файл opencode. "
        "Убедитесь, что OpenCode установлен и доступен в PATH, "
        f"либо разместите бинарник по одному из путей: {checked}."
    )


def _is_pil_image(value: object) -> bool:
    """Проверить, является ли значение изображением Pillow без импорта PIL."""
    module = getattr(type(value), "__module__", "")
    return module == "PIL" or module.startswith("PIL.")


def _is_numpy_value(value: object) -> bool:
    """Проверить, относится ли значение к типам NumPy без импорта NumPy."""
    module = getattr(type(value), "__module__", "")
    return module == "numpy" or module.startswith("numpy.")


def _truncate_string(value: str, limit: int = _MAX_STRING_CHARS) -> str:
    """Ограничить длину произвольной строки, чтобы досье не раздувалось."""
    if len(value) <= limit:
        return value
    return value[:limit]


def _sanitize(value: object, depth: int = 0) -> Any:
    """Рекурсивно привести значение к компактному JSON-сериализуемому виду.

    Удаляются байты, изображения Pillow, массивы NumPy и служебные ключи
    с бинарными картами (см. ``_FORBIDDEN_KEYS``). Неизвестные объекты
    заменяются строковым представлением, поэтому результат всегда можно
    передать в :func:`json.dumps`.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        if isinstance(value, str):
            return _truncate_string(value)
        return value

    if depth >= _MAX_DEPTH:
        return "<вложенность ограничена>"

    # Байты и близкие к ним представления заменяются безопасной меткой.
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<двоичные данные: {len(value)} байт>"

    # Изображения Pillow полностью исключаются из досье.
    if _is_pil_image(value):
        return _OMIT

    # Массивы NumPy могут быть очень большими, поэтому сохраняем только форму.
    if _is_numpy_value(value):
        if getattr(value, "ndim", None) == 0 and hasattr(value, "item"):
            try:
                return _sanitize(value.item(), depth + 1)  # type: ignore[attr-defined]
            except Exception:
                pass
        shape = getattr(value, "shape", None)
        dtype = getattr(value, "dtype", None)
        return f"<numpy: shape={shape}, dtype={dtype}>"

    # Пути и даты удобно хранить строками.
    if isinstance(value, Path):
        return str(value)
    isoformat = getattr(value, "isoformat", None)
    if callable(isoformat):
        try:
            return str(value.isoformat())  # type: ignore[attr-defined]
        except Exception:
            pass

    # Dataclass-объекты раскладываются на поля.
    if is_dataclass(value) and not isinstance(value, type):
        plain: dict[str, Any] = {}
        for field in fields(value):
            plain[field.name] = getattr(value, field.name, None)
        return _sanitize(plain, depth + 1)

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            if key.strip().lower() in _FORBIDDEN_KEYS:
                continue
            cleaned = _sanitize(raw_value, depth + 1)
            if cleaned is not _OMIT:
                result[key] = cleaned
        return result

    if isinstance(value, (list, tuple, set, frozenset)):
        items: list[Any] = []
        for item in value:
            cleaned = _sanitize(item, depth + 1)
            if cleaned is _OMIT:
                continue
            items.append(cleaned)
            if len(items) >= _MAX_LIST_ITEMS:
                break
        return items

    # Последняя попытка: строковое представление неизвестного объекта.
    try:
        rendered = str(value)
    except Exception:
        return "<несериализуемое значение>"
    return _truncate_string(rendered)


def _field_of(source: object, name: str, default: object = None) -> object:
    """Прочитать поле из словаря или объекта с атрибутами."""
    if isinstance(source, dict):
        return source.get(name, default)
    return getattr(source, name, default)


def _assessment_payload(assessment: object) -> dict:
    """Преобразовать ``RiskAssessment`` или совместимый объект в словарь."""
    findings_raw = _field_of(assessment, "findings", []) or []
    findings: list[dict] = []
    if isinstance(findings_raw, (list, tuple, set, frozenset)):
        for item in findings_raw:
            if isinstance(item, dict):
                plain = item
            elif is_dataclass(item) and not isinstance(item, type):
                plain = {field.name: getattr(item, field.name, None) for field in fields(item)}
            elif hasattr(item, "__dict__"):
                plain = dict(vars(item))
            else:
                plain = {"value": item}
            cleaned = _sanitize(plain)
            if isinstance(cleaned, dict):
                findings.append(cleaned)

    score_raw = _field_of(assessment, "score", 0)
    try:
        score = int(score_raw or 0)
    except (TypeError, ValueError):
        score = score_raw

    return {
        "score": score,
        "verdict": str(_field_of(assessment, "verdict", "") or ""),
        "verdict_level": str(_field_of(assessment, "verdict_level", "") or ""),
        "summary": str(_field_of(assessment, "summary", "") or ""),
        "findings": findings,
    }


def _compact_indicators(indicators: object) -> dict:
    """Подготовить индикаторы PDF, сократив слишком длинные текстовые diff'ы.

    Если суммарно в ``text_changed_across_revisions`` больше 50 строк,
    в досье остаются только первые 30 строк (примерно поровну удалённых
    и добавленных), а факт сокращения фиксируется служебными полями.
    """
    cleaned = _sanitize(indicators)
    if not isinstance(cleaned, dict):
        return {}

    difference = cleaned.get("text_changed_across_revisions")
    if not isinstance(difference, dict):
        return cleaned

    removed = difference.get("removed_lines")
    added = difference.get("added_lines")
    removed_lines = list(removed) if isinstance(removed, list) else []
    added_lines = list(added) if isinstance(added, list) else []
    total = len(removed_lines) + len(added_lines)
    if total <= 50:
        return cleaned

    limit = 30
    half = limit // 2
    keep_removed = min(len(removed_lines), half)
    keep_added = min(len(added_lines), limit - keep_removed)
    if keep_added < half:
        keep_removed = min(len(removed_lines), limit - keep_added)

    difference["removed_lines"] = removed_lines[:keep_removed]
    difference["added_lines"] = added_lines[:keep_added]
    difference["truncated"] = True
    difference["original_total_lines"] = total
    return cleaned


def _compact_revisions(
    revisions: object,
    *,
    include_text_excerpt: bool,
    max_text_chars: int,
) -> list[dict]:
    """Собрать краткую сводку ревизий PDF без сырых байтов и лишнего текста.

    Текст извлекается только из последней ревизии и только при разрешённой
    настройке приватности. У остальных ревизий остаются номер, граница,
    короткий хеш, метаданные и список шрифтов.
    """
    if not isinstance(revisions, (list, tuple)):
        return []

    result: list[dict] = []
    last_index = len(revisions) - 1
    for index, revision in enumerate(revisions):
        if not isinstance(revision, dict):
            continue

        fonts_cleaned = _sanitize(revision.get("fonts"))
        if isinstance(fonts_cleaned, list):
            fonts = fonts_cleaned
        elif fonts_cleaned is None:
            fonts = []
        else:
            fonts = [fonts_cleaned]

        sha256 = str(revision.get("sha256") or "")
        metadata = _sanitize(revision.get("metadata") or {})
        summary: dict[str, Any] = {
            "revision": _sanitize(revision.get("revision", index + 1)),
            "byte_end": _sanitize(revision.get("byte_end")),
            "sha256": sha256[:16],
            "metadata": metadata if isinstance(metadata, dict) else {},
            "fonts": fonts,
            "fonts_count": len(fonts),
        }

        if not include_text_excerpt:
            summary["text_omitted_by_privacy_setting"] = True
        elif index == last_index:
            # Текст берётся из исходной ревизии, чтобы лимит max_text_chars
            # применялся точно и не зависел от общего ограничителя строк.
            text = revision.get("text")
            text_value = "" if text is None else str(text)
            if len(text_value) > max_text_chars:
                summary["text"] = text_value[:max_text_chars]
                summary["text_truncated"] = True
                summary["text_original_chars"] = len(text_value)
            else:
                summary["text"] = text_value

        result.append(summary)

    return result


def build_forensic_dossier(
    kind: str,
    analysis: dict,
    assessment: object,
    *,
    include_text_excerpt: bool = True,
    max_text_chars: int = 3000,
) -> dict:
    """Сформировать компактное JSON-сериализуемое досье для ИИ-аналитика.

    Поддерживаются два типа объектов: ``"image"`` и ``"pdf"``. Из результата
    анализа удаляются байты, изображения Pillow и карты визуализаций
    (``raw_bytes``, ``ela_image``, ``noise_image``, ``ghost_image``,
    ``copy_move_image``, ``heatmap_image``, ``thumbnail_image``).

    Аргументы:
        kind: Тип объекта — ``"image"`` или ``"pdf"``.
        analysis: Результат ``analyze_image`` или ``analyze_pdf``.
        assessment: Объект ``RiskAssessment`` или совместимый словарь.
        include_text_excerpt: Включать ли текст последней ревизии PDF.
        max_text_chars: Максимальная длина текстового фрагмента ревизии.

    Возвращает словарь, который можно без потерь передать в ``json.dumps``.
    """
    normalized_kind = str(kind).strip().lower()
    if normalized_kind not in {"image", "pdf"}:
        raise ValueError(
            f"Неподдерживаемый тип досье: {kind!r}. Ожидается 'image' или 'pdf'."
        )

    raw_hashes = analysis.get("hashes") if isinstance(analysis, dict) else {}
    if not isinstance(raw_hashes, dict):
        raw_hashes = {}
    try:
        size_bytes = int(raw_hashes.get("size_bytes") or 0)
    except (TypeError, ValueError):
        size_bytes = 0

    dossier: dict[str, Any] = {
        "kind": normalized_kind,
        "filename": str(analysis.get("filename") or "") if isinstance(analysis, dict) else "",
        "hashes": {
            "sha256": str(raw_hashes.get("sha256") or ""),
            "md5": str(raw_hashes.get("md5") or ""),
            "size_bytes": size_bytes,
        },
        "file_type": _sanitize(
            (analysis.get("file_type") or {}) if isinstance(analysis, dict) else {}
        ),
        "assessment": _assessment_payload(assessment),
    }

    if not isinstance(analysis, dict):
        return dossier

    if normalized_kind == "image":
        dossier["image_info"] = _sanitize(analysis.get("image_info") or {})

        # Более богатый блок metadata (EXIF, XMP, History, IPTC, ICC, C2PA
        # и т. п.) предпочтителен: он включает не только EXIF-теги.
        metadata = analysis.get("metadata")
        if metadata is not None:
            cleaned_metadata = _sanitize(metadata)
            if isinstance(cleaned_metadata, dict) and cleaned_metadata:
                dossier["exif"] = cleaned_metadata
            else:
                dossier["exif"] = _sanitize(analysis.get("exif") or {})
        else:
            dossier["exif"] = _sanitize(analysis.get("exif") or {})

        for key in (
            "ela_stats",
            "noise_stats",
            "ghost_stats",
            "copy_move_stats",
            "ai_analysis",
        ):
            dossier[key] = _sanitize(analysis.get(key) or {})
        return dossier

    dossier["eof_count"] = _sanitize(analysis.get("eof_count", 0))
    dossier["trailing_bytes"] = _sanitize(analysis.get("trailing_bytes", 0))
    dossier["indicators"] = _compact_indicators(analysis.get("indicators") or {})
    dossier["revisions"] = _compact_revisions(
        analysis.get("revisions") or [],
        include_text_excerpt=include_text_excerpt,
        max_text_chars=max_text_chars,
    )
    dossier["deep_analysis"] = _sanitize(analysis.get("deep_analysis") or {})

    return dossier


def _find_session_id(payload: object, depth: int = 0) -> str:
    """Найти ``sessionID`` в любом месте события NDJSON."""
    if depth > 4:
        return ""
    if isinstance(payload, dict):
        for key, value in payload.items():
            normalized = str(key).replace("_", "").lower()
            if normalized == "sessionid" and isinstance(value, str) and value:
                return value
        for value in payload.values():
            if isinstance(value, (dict, list, tuple)):
                found = _find_session_id(value, depth + 1)
                if found:
                    return found
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            if isinstance(item, (dict, list, tuple)):
                found = _find_session_id(item, depth + 1)
                if found:
                    return found
    return ""


def _first_present(mapping: dict, *keys: str) -> object:
    """Вернуть первое не-``None`` значение по списку ключей."""
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return None


def _as_number(value: object) -> int | float | None:
    """Преобразовать значение в число для накопления статистики."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        try:
            numeric = float(value)
        except ValueError:
            return None
        return int(numeric) if numeric.is_integer() else numeric
    return None


def _accumulate_usage(usage: dict[str, Any], payload: object) -> None:
    """Добавить токены и стоимость из события ``step_finish``."""
    if not isinstance(payload, dict):
        return

    tokens = payload.get("tokens")
    if not isinstance(tokens, dict):
        nested_usage = payload.get("usage")
        tokens = nested_usage if isinstance(nested_usage, dict) else payload

    cache = tokens.get("cache")
    if not isinstance(cache, dict):
        cache = {}

    additions = {
        "input": _first_present(tokens, "input", "input_tokens"),
        "output": _first_present(tokens, "output", "output_tokens"),
        "reasoning": _first_present(tokens, "reasoning", "reasoning_tokens"),
        "cache_read": _first_present(tokens, "cache_read", "cacheRead")
        or _first_present(cache, "read"),
        "cache_write": _first_present(tokens, "cache_write", "cacheWrite")
        or _first_present(cache, "write"),
        "cost": _first_present(payload, "cost") or _first_present(tokens, "cost"),
    }
    for key, raw_value in additions.items():
        number = _as_number(raw_value)
        if number is not None:
            usage[key] = usage.get(key, 0) + number


def _extract_error_text(event: dict) -> str:
    """Извлечь человекочитаемое сообщение из события ошибки."""
    candidates: list[str] = []

    def _add(value: object) -> None:
        if isinstance(value, str):
            text = value.strip()
            if text and text not in candidates:
                candidates.append(text)

    error = event.get("error")
    if isinstance(error, str):
        _add(error)
    elif isinstance(error, dict):
        _add(error.get("message"))
        _add(error.get("name"))
        data = error.get("data")
        if isinstance(data, dict):
            _add(data.get("message"))
            _add(data.get("reason"))

    part = event.get("part")
    if isinstance(part, dict):
        _add(part.get("message"))
        part_error = part.get("error")
        if isinstance(part_error, str):
            _add(part_error)
        elif isinstance(part_error, dict):
            _add(part_error.get("message"))
            part_data = part_error.get("data")
            if isinstance(part_data, dict):
                _add(part_data.get("message"))

    _add(event.get("message"))
    return "; ".join(candidates)


def _looks_like_json_line(line: str) -> bool:
    """Проверить, является ли строка самостоятельным JSON-объектом."""
    stripped = line.strip()
    if not stripped.startswith(("{", "[")):
        return False
    try:
        json.loads(stripped)
    except (TypeError, ValueError):
        return False
    return True


def _all_lines_are_json(text: str) -> bool:
    """Проверить, что весь текст состоит только из JSON-строк NDJSON."""
    lines = [line for line in text.splitlines() if line.strip()]
    return bool(lines) and all(_looks_like_json_line(line) for line in lines)


def parse_opencode_ndjson(
    stdout_text: str,
) -> tuple[str, dict[str, Any], str, list[str]]:
    """Разобрать вывод ``opencode run --format json``.

    Обрабатываются события:
    - ``text`` — накапливается ``part.text``;
    - ``step_finish`` — суммируются токены и стоимость;
    - ``error`` и ``step_error`` — собираются сообщения об ошибках.

    ``sessionID`` извлекается из любого события, где он присутствует.

    Аргументы:
        stdout_text: Полный stdout процесса в формате NDJSON.

    Возвращает кортеж ``(full_text, usage, session_id, errors)``.
    Если текстовых событий не найдено, в качестве запасного варианта
    используются непустые строки исходного вывода.
    """
    usage: dict[str, Any] = {
        "input": 0,
        "output": 0,
        "reasoning": 0,
        "cache_read": 0,
        "cache_write": 0,
        "cost": 0,
    }
    session_id = ""
    errors: list[str] = []
    text_parts: list[str] = []

    raw_lines = [line for line in stdout_text.splitlines() if line.strip()]

    for line in raw_lines:
        try:
            event = json.loads(line)
        except (TypeError, ValueError):
            continue
        if not isinstance(event, dict):
            continue

        if not session_id:
            session_id = _find_session_id(event)

        part = event.get("part")
        if not isinstance(part, dict):
            part = {}

        event_type = event.get("type")
        if not isinstance(event_type, str) or not event_type:
            part_type = part.get("type")
            event_type = part_type if isinstance(part_type, str) else ""

        if event_type == "text":
            text = part.get("text")
            if not isinstance(text, str):
                text = event.get("text")
            if isinstance(text, str) and text:
                text_parts.append(text)
        elif event_type == "step_finish":
            _accumulate_usage(usage, part)
            event_tokens = event.get("tokens")
            part_tokens = part.get("tokens")
            # Иногда токены лежат на верхнем уровне события, а не в part.
            if isinstance(event_tokens, dict) and not isinstance(part_tokens, dict):
                _accumulate_usage(usage, event_tokens)
            # Стоимость также может быть указана только на верхнем уровне.
            if _as_number(part.get("cost")) is None:
                event_cost = _as_number(event.get("cost"))
                if event_cost is not None:
                    usage["cost"] = usage.get("cost", 0) + event_cost
        elif event_type in {"error", "step_error"}:
            message = _extract_error_text(event)
            if message and message not in errors:
                errors.append(message)

    if text_parts:
        full_text = "\n".join(text_parts)
    else:
        # Резервный режим: агент мог вернуть обычный текст без NDJSON-событий.
        full_text = "\n".join(line.strip() for line in raw_lines)

    return full_text, usage, session_id, errors


def _build_forensic_prompt(kind: str, dossier_json: str) -> str:
    """Собрать строгий русскоязычный промпт для эксперта-аналитика."""
    kind_label = "изображение" if kind == "image" else "PDF-документ"
    headings = "\n".join(_REPORT_HEADINGS)
    return (
        "Ты — старший эксперт по цифровой криминалистике и технической "
        "экспертизе документов. Твоя задача — критически истолковать готовое "
        "JSON-досье автоматического анализа и подготовить экспертное "
        "заключение на русском языке.\n\n"
        "СТРОГИЕ ОГРАНИЧЕНИЯ (обязательны к соблюдению):\n"
        "1. Работай строго в режиме только для чтения (read-only).\n"
        "2. НЕ вызывай никакие инструменты: не запускай команды и не используй "
        "read, grep, bash, write и любые другие средства.\n"
        "3. НЕ читай и НЕ записывай файлы, не открывай исходный документ.\n"
        "4. Анализируй ИСКЛЮЧИТЕЛЬНО JSON-досье, приведённое ниже.\n"
        "5. Не домысливай отсутствующие факты. Если данных нет, прямо укажи, "
        "что соответствующий признак не предоставлен.\n"
        "6. Каждое утверждение должно опираться на конкретные поля и значения "
        "из досье. Различай наблюдение, вероятную интерпретацию и вывод.\n"
        "7. Обязательно прямо укажи, что анализируется: изображение или PDF. "
        "Для PDF отдельно отметь наличие встроенных изображений/сканов и их "
        "криминалистические показатели, если они есть в досье.\n\n"
        f"Тип анализируемого объекта: {kind_label}.\n\n"
        "Ответь на русском языке в формате Markdown строго по шести разделам:\n"
        f"{headings}\n\n"
        "В разделе 1 дай взвешенный итоговый вердикт и степень уверенности. "
        "В разделе 2 разбери метаданные, хеши, историю редактирования и "
        "хронологию. В разделе 3 оцени визуальные, шумовые, ELA-, "
        "copy-move-, ghost- и ИИ-признаки (для PDF — применительно к "
        "встроенным изображениям и сканам). В разделе 4 разбери структуру "
        "документа, ревизии, скрытые слои, аннотации, подписи и смысловые "
        "несоответствия. В разделе 5 объясни, какие срабатывания могут быть "
        "ложными и почему. В разделе 6 дай практические рекомендации по "
        "дальнейшей проверке и оформлению вывода.\n\n"
        "JSON-ДОСЬЕ:\n"
        f"{dossier_json}\n"
    )


def _build_subprocess_env() -> dict[str, str]:
    """Подготовить окружение с путями ``~/.local/bin`` и ``~/.bun/bin``."""
    env = os.environ.copy()
    preferred = [
        str(Path.home() / ".local/bin"),
        str(Path.home() / ".bun/bin"),
    ]
    current_path = env.get("PATH", "")
    path_parts = preferred + ([current_path] if current_path else [])
    env["PATH"] = os.pathsep.join(path_parts)
    return env


def run_opencode_forensic_analysis(
    kind: str,
    analysis: dict,
    assessment: object,
    *,
    model: str = DEFAULT_FORENSIC_MODEL,
    include_text_excerpt: bool = True,
    timeout_sec: int = 240,
) -> LLMAnalysisResult:
    """Получить экспертное заключение ИИ по криминалистическому досье.

    Аргументы:
        kind: Тип объекта — ``"image"`` или ``"pdf"``.
        analysis: Результат ``analyze_image`` или ``analyze_pdf``.
        assessment: Итоговая оценка риска.
        model: Модель OpenCode для анализа.
        include_text_excerpt: Передавать ли ИИ текст последней ревизии PDF.
        timeout_sec: Максимальное время ожидания ответа в секундах.

    Возвращает :class:`LLMAnalysisResult`. Ошибки поиска бинарника,
    таймаута, ненулевого кода возврата и пустого ответа не возбуждают
    исключений, а аккуратно описываются в поле ``error``.
    """
    started = time.perf_counter()

    def _elapsed() -> float:
        return time.perf_counter() - started

    try:
        dossier = build_forensic_dossier(
            kind,
            analysis,
            assessment,
            include_text_excerpt=include_text_excerpt,
        )
        dossier_json = json.dumps(dossier, ensure_ascii=False, indent=2)
    except Exception as exc:
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=_elapsed(),
            usage={},
            error=f"Не удалось подготовить криминалистическое досье: {exc}",
        )

    try:
        opencode_bin = _resolve_opencode_bin()
    except FileNotFoundError as exc:
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=_elapsed(),
            usage={},
            error=str(exc),
        )

    prompt = _build_forensic_prompt(str(kind).strip().lower(), dossier_json)
    command = [
        opencode_bin,
        "run",
        "--format",
        "json",
        "--archived",
        "-m",
        model,
        "--",
        prompt,
    ]

    try:
        completed = subprocess.run(
            command,
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            env=_build_subprocess_env(),
        )
    except subprocess.TimeoutExpired:
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=_elapsed(),
            usage={},
            error=(
                "ИИ-аналитик не ответил за отведённое время "
                f"({timeout_sec} секунд). Попробуйте увеличить таймаут "
                "или повторить запрос позже."
            ),
        )
    except FileNotFoundError as exc:
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=_elapsed(),
            usage={},
            error=f"Не удалось запустить opencode: {exc}",
        )
    except OSError as exc:
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=_elapsed(),
            usage={},
            error=f"Ошибка запуска opencode: {exc}",
        )

    duration = _elapsed()
    stdout_text = completed.stdout or ""
    stderr_text = completed.stderr or ""
    markdown_report, usage, session_id, errors = parse_opencode_ndjson(stdout_text)

    def _brief(text: str, limit: int = 1500) -> str:
        cleaned = text.strip()
        if len(cleaned) <= limit:
            return cleaned
        return cleaned[:limit] + "…"

    if completed.returncode != 0:
        details = "; ".join(errors)
        if not details:
            details = _brief(stderr_text) or _brief(stdout_text)
        error = f"opencode завершился с кодом {completed.returncode}"
        if details:
            error += f": {details}"
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report=markdown_report,
            duration_sec=duration,
            usage=usage,
            session_id=session_id,
            error=error,
        )

    # Ошибки агента без содержательного текста не должны выглядеть успехом.
    if errors and (not markdown_report.strip() or _all_lines_are_json(markdown_report)):
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=duration,
            usage=usage,
            session_id=session_id,
            error="ИИ-аналитик сообщил об ошибке: " + "; ".join(errors),
        )

    if not markdown_report.strip():
        details = "; ".join(errors) or _brief(stderr_text)
        error = "opencode вернул пустой ответ"
        if details:
            error += f": {details}"
        return LLMAnalysisResult(
            ok=False,
            model=model,
            markdown_report="",
            duration_sec=duration,
            usage=usage,
            session_id=session_id,
            error=error,
        )

    return LLMAnalysisResult(
        ok=True,
        model=model,
        markdown_report=markdown_report,
        duration_sec=duration,
        usage=usage,
        session_id=session_id,
        error=None,
    )
