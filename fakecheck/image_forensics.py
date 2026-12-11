"""Криминалистический анализ растровых изображений.

Реализованы два независимых метода:
- чтение EXIF-метаданных (в первую очередь поля Software);
- ELA (Error Level Analysis) - поиск локально неоднородных областей,
  которые обычно появляются после вставки или повторного сжатия фрагмента.
"""

from __future__ import annotations

import io
import math

import numpy as np
from PIL import ExifTags, Image, ImageDraw

from .hashing import compute_hashes, detect_file_type
from .image_metadata import extract_image_metadata

try:  # OpenCV используется для шумового анализа и поиска клонирования.
    import cv2  # type: ignore
except Exception:  # pragma: no cover - зависит от окружения
    cv2 = None  # type: ignore[assignment]

# Редакторы, наличие которых в EXIF Software повышает риск.
_EDITOR_MARKERS: tuple[str, ...] = (
    "Photoshop",
    "GIMP",
    "Snapseed",
    "PicsArt",
    "Canva",
    "Lightroom",
    "Paint",
)

# Тег Exif IFD: вложенный блок с датами съёмки и параметрами камеры.
_EXIF_IFD_TAG = 0x8769


def _serializable(value: object) -> str | int | float | None:
    """Привести значение EXIF к простому сериализуемому виду."""
    if value is None or isinstance(value, (int, float, str)):
        if isinstance(value, str):
            return value.strip()
        return value
    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace").strip("\x00 ")
        return decoded or value.hex()
    if isinstance(value, (tuple, list)):
        return ", ".join(str(item) for item in value)
    return str(value)


def extract_exif_info(img: Image.Image) -> dict:
    """Извлечь читаемые EXIF-теги и определить редакторы.

    Вложенный Exif IFD читается отдельно и объединяется с верхним уровнем,
    чтобы поля вроде ``DateTimeOriginal`` попали в результат.

    Возвращает словарь ``has_exif``, ``tags``, ``software`` и
    ``detected_editors``.
    """
    tags: dict[str, str | int | float | None] = {}
    try:
        exif = img.getexif()
    except Exception:
        exif = {}

    def _read_ifd(ifd: object) -> None:
        try:
            items = ifd.items()  # type: ignore[attr-defined]
        except Exception:
            return
        for tag_id, raw_value in items:
            name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id:#06x}")
            try:
                value = _serializable(raw_value)
            except Exception:
                value = str(raw_value)
            # Не перезаписываем более специфичное значение верхнего уровня.
            tags.setdefault(str(name), value)

    if exif:
        _read_ifd(exif)
        try:
            nested = exif.get_ifd(_EXIF_IFD_TAG)
        except Exception:
            nested = None
        if nested:
            _read_ifd(nested)

    software_value = tags.get("Software")
    software = str(software_value) if software_value not in (None, "") else None

    detected_editors: list[str] = []
    if software:
        software_lower = software.lower()
        for editor in _EDITOR_MARKERS:
            if editor.lower() in software_lower and editor not in detected_editors:
                detected_editors.append(editor)

    # Некоторые файлы содержат пустой блок EXIF; Software без других тегов
    # тоже считается наличием метаданных.
    has_exif = bool(tags)

    return {
        "has_exif": has_exif,
        "tags": tags,
        "software": software,
        "detected_editors": detected_editors,
    }


def run_ela(
    img: Image.Image,
    quality: int = 90,
    scale: int = 18,
) -> tuple[Image.Image, dict]:
    """Выполнить Error Level Analysis и вернуть карту ошибок и статистику.

    Изображение пересохраняется в JPEG с заданным качеством, после чего
    вычисляется абсолютная разница. Для наглядности разница умножается
    на ``scale`` и ограничивается диапазоном 0..255, а статистика считается
    по сырым значениям ошибки.

    Аргументы:
        img: исходное изображение в любом режиме.
        quality: качество повторного сжатия JPEG.
        scale: коэффициент усиления яркости для визуальной карты.

    Возвращает кортеж ``(ela_image, stats)``.
    """
    rgb = img.convert("RGB")
    buffer = io.BytesIO()
    rgb.save(buffer, format="JPEG", quality=int(quality))
    buffer.seek(0)

    with Image.open(buffer) as recompressed:
        recompressed = recompressed.convert("RGB")
        original_array = np.asarray(rgb, dtype=np.int16)
        recompressed_array = np.asarray(recompressed, dtype=np.int16)

    # Абсолютная ошибка по каналам, приведённая к диапазону 0..255.
    diff = np.abs(original_array - recompressed_array).astype(np.float64)
    diff = np.clip(diff, 0.0, 255.0)

    enhanced = np.clip(diff * float(scale), 0.0, 255.0).astype(np.uint8)
    ela_image = Image.fromarray(enhanced, mode="RGB")

    mean_error = float(np.mean(diff))
    max_error = float(np.max(diff))
    p99_error = float(np.percentile(diff, 99))
    high_contrast_ratio = float(p99_error / max(mean_error, 1e-6))

    stats = {
        "mean_error": mean_error,
        "max_error": max_error,
        "p99_error": p99_error,
        "high_contrast_ratio": high_contrast_ratio,
    }
    return ela_image, stats


def _box_blur_2d(array: np.ndarray, size: int) -> np.ndarray:
    """Сгладить двумерный массив усреднением в окне ``size x size``.

    Реализация через интегральное изображение не требует SciPy и работает
    одинаково быстро для больших картинок.
    """
    array = np.asarray(array, dtype=np.float32)
    if array.ndim != 2 or size <= 1:
        return array
    radius = int(size) // 2
    if radius <= 0:
        return array
    kernel = radius * 2 + 1
    # Для интегрального изображения используем float64, чтобы не терять
    # точность на больших кадрах с крупными значениями MSE.
    padded = np.pad(array.astype(np.float64), radius, mode="edge")
    integral = np.pad(
        padded.cumsum(axis=0).cumsum(axis=1),
        ((1, 0), (1, 0)),
        mode="constant",
    )
    height, width = array.shape
    total = (
        integral[kernel : kernel + height, kernel : kernel + width]
        - integral[0:height, kernel : kernel + width]
        - integral[kernel : kernel + height, 0:width]
        + integral[0:height, 0:width]
    )
    return (total / float(kernel * kernel)).astype(np.float32)


def _jet_colormap(normalized: np.ndarray) -> np.ndarray:
    """Приблизить палитру JET без обязательного OpenCV."""
    values = np.clip(np.asarray(normalized, dtype=np.float32), 0.0, 1.0)
    red = np.clip(1.5 - np.abs(4.0 * values - 3.0), 0.0, 1.0)
    green = np.clip(1.5 - np.abs(4.0 * values - 2.0), 0.0, 1.0)
    blue = np.clip(1.5 - np.abs(4.0 * values - 1.0), 0.0, 1.0)
    return (np.stack((red, green, blue), axis=-1) * 255.0).astype(np.uint8)


def _colorize(normalized: np.ndarray) -> Image.Image:
    """Преобразовать нормированную карту 0..1 в цветное JET-изображение."""
    values = np.clip(np.asarray(normalized, dtype=np.float32), 0.0, 1.0)
    if cv2 is not None:
        try:
            grayscale = (values * 255.0).astype(np.uint8)
            colored = cv2.applyColorMap(grayscale, cv2.COLORMAP_JET)
            colored = cv2.cvtColor(colored, cv2.COLOR_BGR2RGB)
            return Image.fromarray(colored, mode="RGB")
        except Exception:
            pass
    return Image.fromarray(_jet_colormap(values), mode="RGB")


def _block_map_to_image(
    block_map: np.ndarray, block_size: int, height: int, width: int
) -> np.ndarray:
    """Развернуть карту блоков обратно в пиксельный размер изображения."""
    expanded = np.repeat(
        np.repeat(np.asarray(block_map, dtype=np.float32), block_size, axis=0),
        block_size,
        axis=1,
    )
    canvas = np.zeros((height, width), dtype=np.float32)
    copy_height = min(height, expanded.shape[0])
    copy_width = min(width, expanded.shape[1])
    canvas[:copy_height, :copy_width] = expanded[:copy_height, :copy_width]
    if copy_height < height and copy_height > 0:
        canvas[copy_height:, :] = canvas[copy_height - 1, :]
    if copy_width < width and copy_width > 0:
        canvas[:, copy_width:] = canvas[:, copy_width - 1 : copy_width]
    return canvas


def run_noise_analysis(
    img: Image.Image, block_size: int = 16
) -> tuple[Image.Image, dict]:
    """Построить карту локального шума и найти аномальные блоки.

    Высокочастотный остаток получается вычитанием медианного (или box-blur)
    сглаживания. Затем в блоках ``block_size x block_size`` считается
    стандартное отклонение шума, а устойчивые z-оценки строятся по медиане
    и MAD. Высокие значения z указывают на области с иным шумовым профилем,
    что типично для вставок и клонирования.

    Возвращает кортеж ``(noise_heatmap, stats)``.
    """
    block_size = max(4, int(block_size))
    rgb = np.asarray(img.convert("RGB"), dtype=np.float32)
    if rgb.ndim == 2:
        gray = rgb
    else:
        gray = (
            0.299 * rgb[:, :, 0]
            + 0.587 * rgb[:, :, 1]
            + 0.114 * rgb[:, :, 2]
        )

    residual = gray - _box_blur_2d(gray, 3)
    if cv2 is not None:
        try:
            smoothed = cv2.medianBlur(gray.astype(np.float32), 3)
            residual = gray - smoothed
        except Exception:
            residual = gray - _box_blur_2d(gray, 3)

    residual = np.asarray(residual, dtype=np.float32)
    height, width = residual.shape

    rows = height // block_size
    cols = width // block_size
    if rows < 1 or cols < 1:
        # Изображение меньше блока: анализируем его как один блок.
        rows = 1
        cols = 1
        block_std = np.array([[float(np.std(residual))]], dtype=np.float32)
        block_map = np.abs(residual)
        block_map = block_map / max(float(np.max(block_map)), 1e-6)
    else:
        cropped = residual[: rows * block_size, : cols * block_size]
        blocks = cropped.reshape(rows, block_size, cols, block_size)
        block_std = blocks.std(axis=(1, 3)).astype(np.float32)

        flat = block_std.ravel()
        median = float(np.median(flat))
        mad = float(np.median(np.abs(flat - median)))
        sigma = 1.4826 * mad
        if sigma < 1e-6:
            sigma = float(np.std(flat))
        if sigma < 1e-6:
            sigma = 1e-6
        z_scores = (block_std - median) / sigma

        threshold = 3.0
        outlier_mask = z_scores > threshold
        outlier_ratio = (
            float(np.mean(outlier_mask)) if outlier_mask.size else 0.0
        )
        max_zscore = float(np.max(z_scores)) if z_scores.size else 0.0

        # Нормируем z-оценки для цветовой карты, отсекая крайние выбросы.
        upper = max(4.0, float(np.percentile(z_scores, 99)))
        normalized = np.clip(z_scores / upper, 0.0, 1.0)

        suspicious_bboxes: list[list[int]] = []
        if outlier_mask.any():
            ys, xs = np.where(outlier_mask)
            order = np.argsort(z_scores[ys, xs])[::-1][:20]
            for index in order:
                block_y = int(ys[index])
                block_x = int(xs[index])
                suspicious_bboxes.append(
                    [
                        block_x * block_size,
                        block_y * block_size,
                        min(width, (block_x + 1) * block_size),
                        min(height, (block_y + 1) * block_size),
                    ]
                )

        pixel_map = _block_map_to_image(normalized, block_size, height, width)
        heatmap = _colorize(pixel_map)

        flat_std = block_std.ravel()
        mean_noise = float(np.mean(flat_std)) if flat_std.size else 0.0
        noise_cv = float(
            np.std(flat_std) / max(mean_noise, 1e-6)
        ) if flat_std.size else 0.0
        anomalous = bool(max_zscore > 4.5 and outlier_ratio > 0.015)
        stats = {
            "noise_cv": noise_cv,
            "max_zscore": max_zscore,
            "outlier_block_ratio": outlier_ratio,
            "anomalous": anomalous,
            "suspicious_bboxes": suspicious_bboxes,
        }
        return heatmap, stats

    # Ветка для очень маленьких изображений (один блок).
    pixel_map = block_map
    heatmap = _colorize(pixel_map)
    stats = {
        "noise_cv": 0.0,
        "max_zscore": 0.0,
        "outlier_block_ratio": 0.0,
        "anomalous": False,
        "suspicious_bboxes": [],
    }
    return heatmap, stats


def run_jpeg_ghost(
    img: Image.Image,
    qualities: tuple[int, ...] = (60, 70, 75, 80, 85, 90, 95),
) -> tuple[Image.Image, dict]:
    """Выполнить JPEG Ghost анализ для поиска областей иного сжатия.

    Изображение многократно пересохраняется с разными качествами. Для каждого
    качества строится сглаженная карта локальной MSE, а глобальная MSE
    показывает «родное» качество файла. Сильный локальный контраст при
    некотором качестве указывает на фрагмент, сжатый иначе (вставка).

    Возвращает кортеж ``(ghost_image, stats)``.
    """
    rgb = img.convert("RGB")
    original = np.asarray(rgb, dtype=np.float32)
    per_quality: dict[int, dict] = {}

    for raw_quality in qualities:
        quality = max(1, min(100, int(raw_quality)))
        buffer = io.BytesIO()
        try:
            rgb.save(buffer, format="JPEG", quality=quality)
            buffer.seek(0)
            with Image.open(buffer) as recompressed:
                recompressed.load()
                compressed = np.asarray(
                    recompressed.convert("RGB"), dtype=np.float32
                )
        except Exception:
            continue

        if compressed.shape != original.shape:
            continue
        squared = np.mean((original - compressed) ** 2, axis=2)
        local_map = _box_blur_2d(squared, 8)
        global_mse = float(np.mean(squared))
        mean_local = float(np.mean(local_map))
        median_local = float(np.median(local_map))
        p99_local = float(np.percentile(local_map, 99))
        contrast_ratio = float(
            max(1.0, p99_local / max(mean_local, 1e-6))
        )
        per_quality[quality] = {
            "global_mse": global_mse,
            "mean_local": mean_local,
            "median_local": median_local,
            "p99_local": p99_local,
            "contrast_ratio": contrast_ratio,
            "local_map": local_map,
        }

    if not per_quality:
        ghost = Image.fromarray(
            np.zeros((rgb.height, rgb.width), dtype=np.uint8), mode="L"
        )
        return ghost, {
            "best_quality": None,
            "anomaly_score": 0.0,
            "contrast_ratio": 1.0,
            "anomalous": False,
        }

    # Минимальная глобальная MSE соответствует качеству исходного сжатия.
    best_quality = min(
        per_quality, key=lambda quality: per_quality[quality]["global_mse"]
    )
    # Наибольший локальный контраст показывает наиболее неоднородную карту.
    ghost_quality = max(
        per_quality, key=lambda quality: per_quality[quality]["contrast_ratio"]
    )
    chosen = per_quality[ghost_quality]
    upper = max(float(chosen["p99_local"]), 1e-6)
    normalized = np.clip(chosen["local_map"] / upper, 0.0, 1.0)
    ghost_array = (normalized * 255.0).astype(np.uint8)
    ghost_image = Image.fromarray(ghost_array, mode="L")

    best_global_mse = float(per_quality[best_quality]["global_mse"])
    contrast_ratio = float(chosen["contrast_ratio"])
    anomaly_score = float(max(0.0, contrast_ratio - 1.0))
    anomalous = bool(
        contrast_ratio > 6.0 and best_global_mse >= 0.5
    )

    stats = {
        "best_quality": best_quality,
        "anomaly_score": anomaly_score,
        "contrast_ratio": contrast_ratio,
        "anomalous": anomalous,
    }
    return ghost_image, stats


def run_copy_move_detection(img: Image.Image) -> tuple[Image.Image, dict]:
    """Найти возможное клонирование (copy-move) по совпадающим дескрипторам.

    Используются ORB-признаки и BFMatcher с расстоянием Хэмминга. Пары
    отфильтровываются по пространственному расстоянию и расстоянию
    дескрипторов, после чего векторы смещения квантуются в сетку 12 пикселей:
    копирование целой области даёт согласованный кластер смещений.

    Возвращает кортеж ``(annotated_image, stats)``.
    """
    rgb = img.convert("RGB")
    width, height = rgb.size
    scale = 1.0
    if max(width, height) > 1024:
        scale = 1024.0 / float(max(width, height))
        resized = (
            max(1, int(round(width * scale))),
            max(1, int(round(height * scale))),
        )
        working = rgb.resize(resized, Image.Resampling.LANCZOS)
    else:
        working = rgb.copy()

    annotated = working.copy()
    work_width, work_height = working.size

    def _to_original_size(image: Image.Image) -> Image.Image:
        """Вернуть аннотацию в исходном размере кадра."""
        if image.size == rgb.size:
            return image
        return image.resize(rgb.size, Image.Resampling.LANCZOS)

    stats: dict = {
        "matched_pairs": 0,
        "largest_cluster": 0,
        "cluster_count": 0,
        "anomalous": False,
    }

    if cv2 is None:
        return _to_original_size(annotated), stats

    try:
        grayscale = cv2.cvtColor(
            np.asarray(working), cv2.COLOR_RGB2GRAY
        )
        orb = cv2.ORB_create(nfeatures=1500)
        keypoints, descriptors = orb.detectAndCompute(grayscale, None)
        if descriptors is None or len(keypoints) < 2:
            return _to_original_size(annotated), stats

        matcher = cv2.BFMatcher(cv2.NORM_HAMMING)
        matches = matcher.knnMatch(descriptors, descriptors, k=3)
        minimum_distance = max(24, int(min(work_width, work_height) * 0.04))

        seen_pairs: set[frozenset[int]] = set()
        matched_pairs: list[tuple[int, int, float]] = []
        for group in matches:
            if not group:
                continue
            source_index = group[0].queryIdx
            for candidate in group[1:]:
                target_index = candidate.trainIdx
                if target_index == source_index:
                    continue
                pair_key = frozenset((int(source_index), int(target_index)))
                if pair_key in seen_pairs:
                    continue
                x1, y1 = keypoints[source_index].pt
                x2, y2 = keypoints[target_index].pt
                spatial = math.hypot(x2 - x1, y2 - y1)
                if spatial < minimum_distance:
                    continue
                if float(candidate.distance) > 64.0:
                    continue
                seen_pairs.add(pair_key)
                matched_pairs.append(
                    (int(source_index), int(target_index), float(candidate.distance))
                )

        # Группируем смещения в бины 12x12, склеивая противоположные
        # направления, чтобы одна и та же пара не считалась дважды.
        clusters: dict[tuple[int, int], list[tuple[int, int]]] = {}
        for source_index, target_index, _ in matched_pairs:
            x1, y1 = keypoints[source_index].pt
            x2, y2 = keypoints[target_index].pt
            dx = int(round((x2 - x1) / 12.0))
            dy = int(round((y2 - y1) / 12.0))
            if dx < 0 or (dx == 0 and dy < 0):
                dx, dy = -dx, -dy
            clusters.setdefault((dx, dy), []).append(
                (source_index, target_index)
            )

        largest_cluster = max(
            (len(members) for members in clusters.values()), default=0
        )
        cluster_count = sum(
            1 for members in clusters.values() if len(members) >= 2
        )
        anomalous = bool(largest_cluster >= 6)

        # Визуализируем только согласованные кластеры (>= 2 пар).
        draw = ImageDraw.Draw(annotated)
        palette = (
            (255, 64, 64),
            (64, 200, 64),
            (64, 128, 255),
            (255, 200, 32),
            (200, 64, 255),
            (32, 220, 220),
        )
        ordered_clusters = sorted(
            clusters.items(), key=lambda item: len(item[1]), reverse=True
        )
        for cluster_index, (_, members) in enumerate(ordered_clusters):
            if len(members) < 2:
                continue
            color = palette[cluster_index % len(palette)]
            for source_index, target_index in members[:100]:
                x1, y1 = keypoints[source_index].pt
                x2, y2 = keypoints[target_index].pt
                draw.line((x1, y1, x2, y2), fill=color, width=2)
                radius = 3
                for x, y in ((x1, y1), (x2, y2)):
                    draw.ellipse(
                        (x - radius, y - radius, x + radius, y + radius),
                        outline=color,
                        width=2,
                    )

        stats.update(
            {
                "matched_pairs": len(matched_pairs),
                "largest_cluster": largest_cluster,
                "cluster_count": cluster_count,
                "anomalous": anomalous,
            }
        )
    except Exception:
        # Любая ошибка OpenCV не должна ломать общий анализ.
        return _to_original_size(annotated), stats
    return _to_original_size(annotated), stats


def analyze_image(
    data: bytes,
    filename: str = "image.jpg",
    *,
    run_ai: bool = False,
) -> dict:
    """Выполнить полный анализ изображения.

    Важно: EXIF читается сразу после открытия и до приведения к RGB,
    поскольку операция ``convert`` не сохраняет метаданные.

    Возвращает словарь с хешами, типом файла, параметрами изображения,
    EXIF, ELA-картой и статистикой ELA. Дополнительно присутствуют
    метаданные (EXIF/XMP/IPTC/ICC/JPEG DQT), карты шума, JPEG Ghost и
    copy-move, а также необязательный AI-анализ.
    """
    hashes = compute_hashes(data)
    file_type = detect_file_type(data, filename)

    with Image.open(io.BytesIO(data)) as opened:
        # Метаданные читаются до ``convert``: операция не сохраняет info/exif.
        metadata = extract_image_metadata(data, opened)
        exif = extract_exif_info(opened)
        width, height = opened.size
        image_info = {
            "format": opened.format or "unknown",
            "width": int(width),
            "height": int(height),
            "mode": opened.mode,
        }

        # Все растровые методы работают с полной RGB-копией, чтобы не
        # зависеть от ленивой загрузки исходного файла.
        rgb = opened.convert("RGB")
        ela_image, ela_stats = run_ela(rgb)
        noise_image, noise_stats = run_noise_analysis(rgb)
        ghost_image, ghost_stats = run_jpeg_ghost(rgb)
        copy_move_image, copy_move_stats = run_copy_move_detection(rgb)

    if run_ai:
        try:
            from .ai_image_detector import analyze_image_with_ai  # type: ignore

            ai_analysis = analyze_image_with_ai(rgb)
        except ImportError as exc:
            ai_analysis = {"status": "unavailable", "error": str(exc)}
        except Exception as exc:
            ai_analysis = {"status": "error", "error": str(exc)}
    else:
        ai_analysis = {"status": "skipped"}

    return {
        "filename": filename,
        "hashes": hashes,
        "file_type": file_type,
        "image_info": image_info,
        "exif": exif,
        "ela_image": ela_image,
        "ela_stats": ela_stats,
        "metadata": metadata,
        "noise_image": noise_image,
        "noise_stats": noise_stats,
        "ghost_image": ghost_image,
        "ghost_stats": ghost_stats,
        "copy_move_image": copy_move_image,
        "copy_move_stats": copy_move_stats,
        "ai_analysis": ai_analysis,
    }
