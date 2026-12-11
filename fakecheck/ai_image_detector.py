"""Локальный детектор AI-манипуляций с изображениями.

Модуль объединяет два независимых ML-бэкенда:

- TruFor (``fakecheck._trufor``) — карта локальных правок и вероятность
  редактирования изображения;
- классификатор AI-vs-Human из HuggingFace — вероятность того, что
  изображение полностью сгенерировано нейросетью.

``torch``, ``transformers``, ``huggingface_hub`` и ``cv2`` импортируются
только внутри функций, поэтому импорт пакета ``fakecheck`` остаётся быстрым
и не падает при отсутствии весов или ML-зависимостей.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import time
from functools import lru_cache
from pathlib import Path

import numpy as np
from PIL import Image

__all__ = ["analyze_image_with_ai"]

logger = logging.getLogger(__name__)

TRUFOR_REPO_ID = "DaniilOr/detect"
TRUFOR_WEIGHT_FILE = "weights/trufor.pth.tar"
DEFAULT_AIGEN_MODEL = "Ateeqq/ai-vs-human-image-detector"

_TRUFOR_TAMPER_THRESHOLD = 0.55
_AIGEN_THRESHOLD = 0.70
_MIN_SIDE = 64
_SIDE_MULTIPLE = 8

_AI_LABEL_TOKENS = {
    "ai",
    "aigc",
    "fake",
    "faked",
    "artificial",
    "generated",
    "synthetic",
    "gan",
    "deepfake",
    "manipulated",
}
_HUMAN_LABEL_TOKENS = {
    "human",
    "hum",
    "real",
    "authentic",
    "natural",
    "photo",
    "photograph",
    "camera",
    "genuine",
}


# ---------------------------------------------------------------------------
# Общие вспомогательные функции
# ---------------------------------------------------------------------------


def _cache_root() -> Path:
    """Корневой каталог кеша FakeCheck."""
    default = Path.home() / ".cache" / "fakecheck"
    return Path(os.environ.get("FAKECHECK_CACHE_DIR") or default).expanduser()


def _trufor_root() -> Path:
    """Каталог со встроенной реализацией TruFor."""
    return Path(__file__).resolve().parent / "_trufor"


def _describe_error(exc: BaseException) -> str:
    """Короткое и безопасное описание исключения для итогового словаря."""
    text = str(exc).strip()
    if len(text) > 500:
        text = text[:497] + "..."
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _configure_torch_threads(torch_module: object) -> None:
    """Ограничить число CPU-потоков torch, не ломая запуск при ошибке."""
    try:
        torch_module.set_num_threads(min(8, os.cpu_count() or 4))
    except Exception:  # pragma: no cover - зависит от окружения
        logger.debug("Не удалось настроить число потоков torch", exc_info=True)


def _target_size(width: int, height: int, max_side: int) -> tuple[int, int]:
    """Подобрать размер входа TruFor: aspect ratio, кратность 8, минимум 64."""
    max_side = max(_MIN_SIDE, int(max_side))
    longest = max(int(width), int(height), 1)
    scale = min(1.0, max_side / float(longest))

    def _snap(value: float) -> int:
        return max(_MIN_SIDE, int(round(value / _SIDE_MULTIPLE)) * _SIDE_MULTIPLE)

    new_width = _snap(width * scale)
    new_height = _snap(height * scale)

    # При кратности 8 округление не должно вывести за max_side.
    limit = max(_MIN_SIDE, (max_side // _SIDE_MULTIPLE) * _SIDE_MULTIPLE)
    return min(new_width, limit), min(new_height, limit)


def _percent(value: float | None) -> str:
    if value is None:
        return "н/д"
    return f"{float(value) * 100:.1f}%"


# ---------------------------------------------------------------------------
# TruFor
# ---------------------------------------------------------------------------


def _ensure_trufor_weights(weight_path: Path) -> Path:
    """Скачать веса TruFor в кеш FakeCheck, если их ещё нет."""
    if weight_path.is_file():
        return weight_path

    weight_path.parent.mkdir(parents=True, exist_ok=True)

    from huggingface_hub import hf_hub_download

    cache_dir = weight_path.parents[1]
    try:
        downloaded = hf_hub_download(
            repo_id=TRUFOR_REPO_ID,
            filename=TRUFOR_WEIGHT_FILE,
            local_dir=str(cache_dir),
        )
    except TypeError:
        # Старые версии huggingface_hub могут не поддерживать local_dir.
        downloaded = hf_hub_download(
            repo_id=TRUFOR_REPO_ID,
            filename=TRUFOR_WEIGHT_FILE,
            cache_dir=str(cache_dir / "hf-cache"),
        )

    downloaded_path = Path(downloaded)
    if downloaded_path.resolve() != weight_path.resolve():
        if not downloaded_path.is_file():
            raise FileNotFoundError(f"Веса TruFor не найдены: {downloaded_path}")
        shutil.copy2(downloaded_path, weight_path)
    return weight_path


@lru_cache(maxsize=1)
def _load_trufor_model():
    """Загрузить и закешировать модель TruFor (только CPU)."""
    import torch

    from ._trufor.config import _C
    from ._trufor.models.cmx.builder_np_conf import myEncoderDecoder

    _configure_torch_threads(torch)

    # Копия глобального конфига, чтобы не менять состояние пакета _trufor.
    cfg = _C.clone()
    cfg.defrost()
    cfg.merge_from_file(str(_trufor_root() / "trufor.yaml"))
    cfg.freeze()

    weight_path = _cache_root() / TRUFOR_WEIGHT_FILE
    _ensure_trufor_weights(weight_path)

    model = myEncoderDecoder(cfg=cfg)

    checkpoint = torch.load(weight_path, map_location="cpu", weights_only=False)
    if isinstance(checkpoint, dict):
        state_dict = checkpoint.get("state_dict", checkpoint)
    else:
        state_dict = checkpoint
    if not isinstance(state_dict, dict):
        raise TypeError("Некорректный формат чекпоинта TruFor")

    # Официальный чекпоинт может быть сохранён после DataParallel.
    cleaned_state = {}
    for key, value in state_dict.items():
        if key.startswith("module."):
            key = key[len("module."):]
        cleaned_state[key] = value

    model.load_state_dict(cleaned_state)
    model.to("cpu")
    model.eval()
    return model


def _build_suspicious_regions(
    loc_map: np.ndarray,
    original_width: int,
    original_height: int,
    cv2_module: object,
) -> list[dict]:
    """Найти связные области правок и пересчитать их в координаты оригинала."""
    mask = (loc_map > 0.5).astype(np.uint8)
    num_labels, labels, stats, _centroids = cv2_module.connectedComponentsWithStats(
        mask, connectivity=8
    )

    analyzed_height, analyzed_width = loc_map.shape
    scale_x = original_width / float(analyzed_width)
    scale_y = original_height / float(analyzed_height)
    total_area = float(loc_map.size)

    regions: list[dict] = []
    for label_index in range(1, int(num_labels)):
        x = int(stats[label_index, cv2_module.CC_STAT_LEFT])
        y = int(stats[label_index, cv2_module.CC_STAT_TOP])
        width = int(stats[label_index, cv2_module.CC_STAT_WIDTH])
        height = int(stats[label_index, cv2_module.CC_STAT_HEIGHT])
        area = int(stats[label_index, cv2_module.CC_STAT_AREA])
        if area < 16:
            continue

        x1 = int(round(x * scale_x))
        y1 = int(round(y * scale_y))
        x2 = int(round((x + width) * scale_x))
        y2 = int(round((y + height) * scale_y))

        x1 = max(0, min(original_width, x1))
        y1 = max(0, min(original_height, y1))
        x2 = max(x1, min(original_width, x2))
        y2 = max(y1, min(original_height, y2))

        component = labels[y:y + height, x:x + width] == label_index
        max_prob = (
            float(loc_map[y:y + height, x:x + width][component].max())
            if component.any()
            else 0.0
        )

        regions.append(
            {
                "x1": x1,
                "y1": y1,
                "x2": x2,
                "y2": y2,
                "area_ratio": float(area) / total_area,
                "max_prob": max_prob,
            }
        )

    regions.sort(key=lambda item: item["area_ratio"], reverse=True)
    return regions


def _build_heatmap(loc_map: np.ndarray, rgb: Image.Image, cv2_module: object) -> Image.Image:
    """Совместить карту вероятностей TruFor с исходным RGB-изображением."""
    width, height = rgb.size

    resized_map = cv2_module.resize(
        loc_map.astype(np.float32), (width, height), interpolation=cv2_module.INTER_LINEAR
    )
    color_map = np.clip(resized_map * 255.0, 0.0, 255.0).astype(np.uint8)
    jet_bgr = cv2_module.applyColorMap(color_map, cv2_module.COLORMAP_JET)
    jet_rgb = cv2_module.cvtColor(jet_bgr, cv2_module.COLOR_BGR2RGB)

    original = np.asarray(rgb, dtype=np.float32)
    blended = np.clip(0.55 * original + 0.45 * jet_rgb.astype(np.float32), 0.0, 255.0)
    return Image.fromarray(blended.astype(np.uint8), mode="RGB")


def _empty_trufor_result(error: str, duration_sec: float = 0.0) -> dict:
    return {
        "status": "unavailable",
        "tamper_probability": None,
        "confidence_mean": None,
        "edited_area_ratio": None,
        "suspicious_regions": [],
        "heatmap_image": None,
        "duration_sec": float(duration_sec),
        "error": error,
    }


def _run_trufor(img: Image.Image, max_side: int) -> dict:
    """Выполнить анализ TruFor и вернуть нормализованный результат."""
    started = time.perf_counter()
    try:
        model = _load_trufor_model()

        import cv2
        import torch
        import torch.nn.functional as F

        rgb = img.convert("RGB")
        original_width, original_height = rgb.size

        target_width, target_height = _target_size(
            original_width, original_height, max_side
        )
        resized = rgb.resize(
            (target_width, target_height), Image.Resampling.LANCZOS
        )
        array = np.asarray(resized)
        tensor = (
            torch.tensor(array.transpose(2, 0, 1), dtype=torch.float32).unsqueeze(0)
            / 256.0
        )

        with torch.no_grad():
            pred, conf, det, _npp = model(tensor)

        loc_map = F.softmax(pred.squeeze(0), dim=0)[1].cpu().numpy().astype(np.float32)

        confidence_mean = (
            float(torch.sigmoid(conf.squeeze(0)[0]).mean().item())
            if conf is not None
            else None
        )
        tamper_probability = (
            float(torch.sigmoid(det).item())
            if det is not None
            else float(np.percentile(loc_map, 99))
        )
        edited_area_ratio = float(np.mean(loc_map > 0.5))

        suspicious_regions = _build_suspicious_regions(
            loc_map, original_width, original_height, cv2
        )
        heatmap_image = _build_heatmap(loc_map, rgb, cv2)

        return {
            "status": "ok",
            "tamper_probability": tamper_probability,
            "confidence_mean": confidence_mean,
            "edited_area_ratio": edited_area_ratio,
            "suspicious_regions": suspicious_regions,
            "heatmap_image": heatmap_image,
            "duration_sec": float(time.perf_counter() - started),
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001 - бэкенд не должен ронять анализ
        logger.warning("TruFor недоступен: %s", _describe_error(exc))
        return _empty_trufor_result(
            _describe_error(exc), duration_sec=time.perf_counter() - started
        )


# ---------------------------------------------------------------------------
# AI-generated classifier
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _load_aigen_model():
    """Загрузить и закешировать классификатор AI-vs-Human (только CPU)."""
    import torch
    from transformers import AutoImageProcessor, AutoModelForImageClassification

    _configure_torch_threads(torch)

    model_name = os.environ.get("FAKECHECK_AIGEN_MODEL") or DEFAULT_AIGEN_MODEL
    processor = AutoImageProcessor.from_pretrained(model_name)
    model = AutoModelForImageClassification.from_pretrained(model_name)
    model.to("cpu")
    model.eval()
    return processor, model, model_name


def _classify_label(label: str) -> str:
    """Отнести текстовую метку класса к ``ai``, ``human`` или ``unknown``."""
    text = str(label).strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", text)

    tokens = {token for token in re.split(r"[^a-z0-9]+", text) if token}
    if tokens & _AI_LABEL_TOKENS:
        return "ai"
    if tokens & _HUMAN_LABEL_TOKENS:
        return "human"

    if compact.startswith("ai") or compact.startswith("aigc"):
        return "ai"
    if any(
        marker in compact
        for marker in ("aigenerated", "artificial", "synthetic", "generated", "deepfake")
    ):
        return "ai"
    if compact.startswith("hum") or compact in {"real", "genuine"}:
        return "human"
    if any(
        marker in compact
        for marker in ("human", "authentic", "natural", "photograph")
    ):
        return "human"
    return "unknown"


def _interpret_aigen_probabilities(
    probabilities: np.ndarray, labels: list[str]
) -> tuple[float | None, float | None, str]:
    """Сопоставить выходы классификатора с вероятностями AI/Human."""
    kinds = [_classify_label(label) for label in labels]
    ai_indices = [index for index, kind in enumerate(kinds) if kind == "ai"]
    human_indices = [index for index, kind in enumerate(kinds) if kind == "human"]
    predicted_index = int(np.argmax(probabilities))
    predicted_label = labels[predicted_index] if labels else str(predicted_index)

    # Для бинарного классификатора неизвестную метку считаем дополнением
    # известной, чтобы не потерять вероятность второго класса.
    if not ai_indices and not human_indices:
        if len(probabilities) == 2:
            ai_indices, human_indices = [0], [1]
        else:
            return None, None, predicted_label
    elif not ai_indices:
        if len(probabilities) == 2:
            ai_indices = [index for index in range(len(probabilities)) if index not in human_indices]
        else:
            ai_indices = [
                index for index, kind in enumerate(kinds) if kind != "human"
            ]
    elif not human_indices:
        if len(probabilities) == 2:
            human_indices = [index for index in range(len(probabilities)) if index not in ai_indices]
        else:
            human_indices = [
                index for index, kind in enumerate(kinds) if kind != "ai"
            ]

    ai_probability = (
        float(sum(float(probabilities[index]) for index in ai_indices))
        if ai_indices
        else 0.0
    )
    human_probability = (
        float(sum(float(probabilities[index]) for index in human_indices))
        if human_indices
        else 0.0
    )
    return ai_probability, human_probability, predicted_label


def _empty_aigen_result(error: str, duration_sec: float = 0.0) -> dict:
    return {
        "status": "unavailable",
        "ai_generated_probability": None,
        "human_probability": None,
        "predicted_label": None,
        "model_name": os.environ.get("FAKECHECK_AIGEN_MODEL") or DEFAULT_AIGEN_MODEL,
        "duration_sec": float(duration_sec),
        "error": error,
    }


def _run_aigen(img: Image.Image) -> dict:
    """Выполнить классификацию AI-vs-Human и вернуть нормализованный результат."""
    started = time.perf_counter()
    model_name = os.environ.get("FAKECHECK_AIGEN_MODEL") or DEFAULT_AIGEN_MODEL
    try:
        processor, model, loaded_model_name = _load_aigen_model()
        model_name = loaded_model_name

        import torch

        rgb = img.convert("RGB")
        inputs = processor(images=rgb, return_tensors="pt")
        with torch.no_grad():
            logits = model(**inputs).logits

        probabilities = torch.softmax(logits, dim=-1)[0].detach().cpu().numpy()
        id2label = getattr(model.config, "id2label", None) or {}
        labels = [
            str(id2label.get(index, id2label.get(str(index), f"LABEL_{index}")))
            for index in range(int(probabilities.shape[0]))
        ]

        ai_probability, human_probability, predicted_label = (
            _interpret_aigen_probabilities(probabilities, labels)
        )

        return {
            "status": "ok",
            "ai_generated_probability": ai_probability,
            "human_probability": human_probability,
            "predicted_label": predicted_label,
            "model_name": model_name,
            "duration_sec": float(time.perf_counter() - started),
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001 - бэкенд не должен ронять анализ
        logger.warning("AI-generated классификатор недоступен: %s", _describe_error(exc))
        return _empty_aigen_result(
            _describe_error(exc), duration_sec=time.perf_counter() - started
        )


# ---------------------------------------------------------------------------
# Итоговый вердикт
# ---------------------------------------------------------------------------


def _build_summary_text(
    verdict: str, trufor_result: dict, aigen_result: dict
) -> str:
    """Сформировать краткое русскоязычное резюме."""
    if verdict == "edited_likely":
        text = (
            "Вероятно, изображение отредактировано: нейросетевой детектор оценивает "
            f"вероятность правки в {_percent(trufor_result.get('tamper_probability'))}."
        )
        regions = trufor_result.get("suspicious_regions") or []
        if regions:
            text += f" Подозрительных областей: {len(regions)}."
        if aigen_result.get("status") == "ok":
            text += (
                " Признаки ИИ-генерации: "
                f"{_percent(aigen_result.get('ai_generated_probability'))}."
            )
        return text

    if verdict == "ai_generated_likely":
        text = (
            "Вероятно, изображение сгенерировано ИИ: "
            f"{_percent(aigen_result.get('ai_generated_probability'))}."
        )
        if trufor_result.get("status") == "ok":
            text += (
                " Детектор правок: вероятность редактирования "
                f"{_percent(trufor_result.get('tamper_probability'))}."
            )
        return text

    if verdict == "authentic_likely":
        details = []
        if trufor_result.get("status") == "ok":
            details.append(
                f"Детектор правок: {_percent(trufor_result.get('tamper_probability'))}"
            )
        if aigen_result.get("status") == "ok":
            details.append(
                "ИИ-генерация "
                f"{_percent(aigen_result.get('ai_generated_probability'))}"
            )
        suffix = f" ({'; '.join(details)})." if details else "."
        return "Явных признаков редактирования или ИИ-генерации не обнаружено" + suffix

    errors = [
        result.get("error")
        for result in (trufor_result, aigen_result)
        if result.get("status") != "ok" and result.get("error")
    ]
    text = "Не удалось получить достоверную оценку: ML-модели недоступны."
    if errors:
        text += " " + "; ".join(str(error) for error in errors)
    return text


# ---------------------------------------------------------------------------
# Публичный API
# ---------------------------------------------------------------------------


def analyze_image_with_ai(
    img: Image.Image,
    *,
    enable_trufor: bool = True,
    enable_aigen: bool = True,
    max_side: int = 768,
) -> dict:
    """Проанализировать изображение локальными ML-моделями.

    Аргументы:
        img: исходное изображение PIL.
        enable_trufor: включить поиск локальных правок через TruFor.
        enable_aigen: включить классификатор AI-vs-Human.
        max_side: максимальная сторона входа TruFor (кратность 8, минимум 64).

    Возвращает словарь с результатами обоих бэкендов, общим статусом,
    вердиктом и кратким текстовым резюме. Ошибки загрузки моделей или весов
    не выбрасываются наружу, а отражаются в полях ``status``/``error``.
    """
    trufor_result = (
        _run_trufor(img, max_side)
        if enable_trufor
        else _empty_trufor_result("Отключено: enable_trufor=False")
    )
    aigen_result = (
        _run_aigen(img)
        if enable_aigen
        else _empty_aigen_result("Отключено: enable_aigen=False")
    )

    trufor_ok = trufor_result.get("status") == "ok"
    aigen_ok = aigen_result.get("status") == "ok"
    ok_count = int(trufor_ok) + int(aigen_ok)

    if ok_count == 2:
        status = "ok"
    elif ok_count == 1:
        status = "partial"
    else:
        status = "unavailable"

    tamper_probability = trufor_result.get("tamper_probability")
    ai_probability = aigen_result.get("ai_generated_probability")

    if (
        trufor_ok
        and tamper_probability is not None
        and float(tamper_probability) >= _TRUFOR_TAMPER_THRESHOLD
    ):
        verdict = "edited_likely"
    elif (
        aigen_ok
        and ai_probability is not None
        and float(ai_probability) >= _AIGEN_THRESHOLD
    ):
        verdict = "ai_generated_likely"
    elif trufor_ok or aigen_ok:
        verdict = "authentic_likely"
    else:
        verdict = "inconclusive"

    return {
        "status": status,
        "trufor": trufor_result,
        "ai_generated": aigen_result,
        "summary_verdict": verdict,
        "summary_text": _build_summary_text(verdict, trufor_result, aigen_result),
    }
