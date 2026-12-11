"""Скоринг индикаторов и формирование итогового вердикта.

Каждый найденный индикатор описывается объектом :class:`Finding`
с весом и ссылкой на стандарт/методику. Суммарный вес ограничен 100,
а вердикт определяется фиксированными порогами.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Finding:
    """Один индикатор риска с обоснованием и нормативной ссылкой."""

    code: str
    title: str
    description: str
    severity: str
    weight: int
    standard_ref: str


@dataclass
class RiskAssessment:
    """Итоговая оценка риска по набору индикаторов."""

    score: int
    verdict: str
    verdict_level: str
    findings: list[Finding]
    summary: str


def _severity_for_weight(weight: int) -> str:
    """Сопоставить весу индикатора уровень критичности."""
    if weight >= 40:
        return "high"
    if weight >= 20:
        return "medium"
    return "low"


_LEVEL_LABELS = {
    "low": "низкий",
    "medium": "средний",
    "high": "высокий",
}


def _build_assessment(findings: list[Finding]) -> RiskAssessment:
    """Посчитать балл, вердикт и сводку по списку индикаторов."""
    score = min(100, sum(finding.weight for finding in findings))

    if score <= 29:
        verdict_level = "low"
        verdict = "Признаков подделки не обнаружено"
    elif score <= 59:
        verdict_level = "medium"
        verdict = "Подозрительный документ — требуется проверка"
    else:
        verdict_level = "high"
        verdict = "Высокая вероятность подделки / модификации"

    if findings:
        summary = (
            f"Обнаружено индикаторов: {len(findings)}. "
            f"Суммарный балл риска: {score} из 100. "
            f"Уровень: {_LEVEL_LABELS.get(verdict_level, verdict_level)}."
        )
    else:
        summary = (
            "Индикаторов модификации не обнаружено. "
            "Суммарный балл риска: 0 из 100. Уровень: низкий."
        )

    return RiskAssessment(
        score=score,
        verdict=verdict,
        verdict_level=verdict_level,
        findings=findings,
        summary=summary,
    )


def _extension_mismatch_finding(file_type: dict) -> Finding | None:
    """Сформировать индикатор несовпадения расширения и сигнатуры."""
    if file_type.get("extension_match", False):
        return None
    return Finding(
        code="extension_mismatch",
        title="Расширение не соответствует сигнатуре",
        description=(
            f"Определённый тип: {file_type.get('file_type')}, "
            f"расширение: {file_type.get('extension') or 'отсутствует'}. "
            "Несовпадение может быть признаком маскировки файла."
        ),
        severity=_severity_for_weight(20),
        weight=20,
        standard_ref="RFC 3227",
    )


def evaluate_pdf_risk(analysis: dict) -> RiskAssessment:
    """Оценить риск модификации PDF по результатам ``analyze_pdf``."""
    indicators = analysis.get("indicators") or {}
    file_type = analysis.get("file_type") or {}
    findings: list[Finding] = []

    text_diff = indicators.get("text_changed_across_revisions")
    if text_diff:
        removed = text_diff.get("removed_lines") or []
        added = text_diff.get("added_lines") or []
        findings.append(
            Finding(
                code="text_changed_across_revisions",
                title="Текст изменён между ревизиями",
                description=(
                    "Текстовый слой отличается между первой и последней ревизией. "
                    f"Удалено строк: {len(removed)}, добавлено строк: {len(added)}. "
                    "Это может указывать на правку содержания документа."
                ),
                severity=_severity_for_weight(45),
                weight=45,
                standard_ref="ISO 32000-1 §7.5.6",
            )
        )

    if indicators.get("multiple_revisions"):
        findings.append(
            Finding(
                code="multiple_revisions",
                title="Несколько инкрементальных ревизий",
                description=(
                    "В файле найдено более одного маркера конца файла (%%EOF), "
                    "то есть документ сохранялся инкрементально. Предыдущие "
                    "версии содержимого остаются в файле."
                ),
                severity=_severity_for_weight(25),
                weight=25,
                standard_ref="ISO 32000-1 §7.5.6",
            )
        )

    producer_change = indicators.get("producer_changed")
    if producer_change:
        findings.append(
            Finding(
                code="producer_changed",
                title="Смена программы-производителя",
                description=(
                    "Producer/Creator первой и последней ревизии различаются: "
                    f"{producer_change.get('first')} -> {producer_change.get('last')}. "
                    "Документ обрабатывался сторонним инструментом."
                ),
                severity=_severity_for_weight(30),
                weight=30,
                standard_ref="ISO 32000-1 §14.3.3",
            )
        )

    suspicious_editor = indicators.get("suspicious_editor") or []
    if suspicious_editor:
        findings.append(
            Finding(
                code="suspicious_editor",
                title="Метаданные содержат популярный редактор",
                description=(
                    "В Producer/Creator найдены упоминания редакторов: "
                    + ", ".join(suspicious_editor)
                    + ". Такие инструменты часто используются для пересохранения "
                    "и правки готовых документов."
                ),
                severity=_severity_for_weight(35),
                weight=35,
                standard_ref="ISO 32000-1 §14.3.3",
            )
        )

    date_anomaly = indicators.get("date_anomaly")
    if date_anomaly:
        findings.append(
            Finding(
                code="date_anomaly",
                title="Аномалия дат создания и изменения",
                description=(
                    "Хронология метаданных нарушена: "
                    f"CreationDate={date_anomaly.get('creation_date')}, "
                    f"ModDate={date_anomaly.get('mod_date')}, "
                    f"разница={date_anomaly.get('delta_seconds')} с."
                ),
                severity=_severity_for_weight(20),
                weight=20,
                standard_ref="NIST SP 800-86",
            )
        )

    font_drift = indicators.get("font_subset_drift") or []
    if font_drift:
        findings.append(
            Finding(
                code="font_subset_drift",
                title="Неоднородный набор шрифтов на странице",
                description=(
                    "На одной или нескольких страницах обнаружено необычно много "
                    "подмножеств/семейств шрифтов. " + "; ".join(font_drift)
                ),
                severity=_severity_for_weight(15),
                weight=15,
                standard_ref="ISO 32000-1 §9.6",
            )
        )

    if not file_type.get("extension_match", False):
        mismatch = _extension_mismatch_finding(file_type)
        if mismatch is not None:
            findings.append(mismatch)

    if indicators.get("trailing_bytes_anomaly"):
        findings.append(
            Finding(
                code="trailing_bytes_anomaly",
                title="Данные после маркера конца PDF",
                description=(
                    f"После последнего %%EOF найдено {analysis.get('trailing_bytes')} байт. "
                    "Посторонние данные могут содержать скрытую информацию."
                ),
                severity=_severity_for_weight(15),
                weight=15,
                standard_ref="ISO 32000-1 §7.5.5",
            )
        )

    deep_analysis = analysis.get("deep_analysis") or {}

    xmp_mismatch = (
        indicators.get("xmp_info_mismatch")
        or deep_analysis.get("xmp_info_mismatch")
        or []
    )
    if xmp_mismatch:
        mismatch_details: list[str] = []
        for item in xmp_mismatch:
            if isinstance(item, dict):
                mismatch_details.append(
                    f"{item.get('field')}: /Info={item.get('info')} <> "
                    f"XMP={item.get('xmp')}"
                )
            else:
                mismatch_details.append(str(item))
        findings.append(
            Finding(
                code="xmp_info_mismatch",
                title="Расхождение XMP-метаданных и словаря /Info",
                description=(
                    "Данные XMP не совпадают с классическим словарём /Info: "
                    + "; ".join(mismatch_details)
                    + ". Подобное расхождение возникает при пересохранении "
                    "документа разными инструментами."
                ),
                severity="medium",
                weight=30,
                standard_ref="ISO 32000-1 §14.3.2",
            )
        )

    if indicators.get("xmp_edit_history") or deep_analysis.get("xmp_edit_history"):
        xmp_history = deep_analysis.get("xmp_history") or []
        findings.append(
            Finding(
                code="xmp_edit_history",
                title="XMP содержит историю редактирования",
                description=(
                    "В пакете XMP присутствует журнал xmpMM:History"
                    + (f" (событий: {len(xmp_history)})" if xmp_history else "")
                    + " или различающиеся DocumentID/InstanceID. Это "
                    "указывает на последовательные правки документа."
                ),
                severity="medium",
                weight=20,
                standard_ref="ISO 32000-1 §14.3.2",
            )
        )

    whiteouts = (
        indicators.get("whiteout_overlays")
        or deep_analysis.get("whiteout_overlays")
        or []
    )
    if whiteouts:
        whiteout_pages = sorted(
            {
                int(item.get("page"))
                for item in whiteouts
                if isinstance(item, dict) and item.get("page") is not None
            }
        )
        covered_texts = [
            str(item.get("covered_text"))
            for item in whiteouts
            if isinstance(item, dict) and item.get("covered_text")
        ]
        page_text = (
            ", ".join(str(page) for page in whiteout_pages)
            if whiteout_pages
            else "не определены"
        )
        findings.append(
            Finding(
                code="whiteout_overlay_detected",
                title="Обнаружены перекрытия текста (whiteout)",
                description=(
                    f"Найдено непрозрачных светлых прямоугольников поверх "
                    f"существующего текста: {len(whiteouts)}. Страницы: "
                    f"{page_text}. Перекрытый текст: "
                    + ("; ".join(covered_texts[:5]) if covered_texts else "не извлечён")
                    + ". Это типичный способ заклеить старые реквизиты."
                ),
                severity="high",
                weight=40,
                standard_ref="ISO 32000-1 §8.5",
            )
        )

    if indicators.get("post_signature_modification") or deep_analysis.get(
        "post_signature_modification"
    ):
        findings.append(
            Finding(
                code="post_signature_modification",
                title="Файл изменён после цифровой подписи",
                description=(
                    "Диапазон ByteRange подписи не покрывает весь файл: после "
                    "подписания в документ были добавлены данные. Цифровая "
                    "подпись не подтверждает текущее содержимое."
                ),
                severity="high",
                weight=50,
                standard_ref="ISO 32000-1 §12.8",
            )
        )

    annotations = (
        indicators.get("suspicious_annotations")
        or deep_analysis.get("annotations")
        or []
    )
    if annotations:
        annotation_types = sorted(
            {
                str(item.get("type"))
                for item in annotations
                if isinstance(item, dict) and item.get("type")
            }
        )
        findings.append(
            Finding(
                code="suspicious_annotations",
                title="Подозрительные аннотации и пометки",
                description=(
                    f"Найдено аннотаций, способных изменять или скрывать "
                    f"содержимое: {len(annotations)}"
                    + (
                        " (" + ", ".join(annotation_types) + ")"
                        if annotation_types
                        else ""
                    )
                    + ". Проверьте штампы, заливки и комментарии авторов."
                ),
                severity="low",
                weight=15,
                standard_ref="ISO 32000-1 §12.5",
            )
        )

    active_elements = indicators.get("active_security_elements")
    if not isinstance(active_elements, dict):
        active_elements = {}
    if not active_elements:
        active_elements = deep_analysis.get("active_elements") or {}
    active_truthy = {
        str(key): value
        for key, value in active_elements.items()
        if value
    }
    hidden_text = deep_analysis.get("hidden_text") or []
    ocg_layers = deep_analysis.get("ocg_layers") or []
    ocg_anomalies = [
        layer
        for layer in ocg_layers
        if isinstance(layer, dict)
        and (layer.get("on") is False or layer.get("usage"))
    ]
    if active_truthy or hidden_text or ocg_anomalies:
        active_details: list[str] = []
        if active_truthy:
            active_details.append(
                "активные элементы: "
                + ", ".join(
                    f"{key}({value})" for key, value in sorted(active_truthy.items())
                )
            )
        if hidden_text:
            active_details.append(f"скрытый текст: {len(hidden_text)} фрагм.")
        if ocg_anomalies:
            active_details.append(f"аномалии слоёв OCG: {len(ocg_anomalies)}")
        findings.append(
            Finding(
                code="hidden_layers_or_active_content",
                title="Скрытые слои или активное содержимое",
                description=(
                    "В документе обнаружены скрытые/активные элементы: "
                    + "; ".join(active_details)
                    + ". Они могут скрывать содержимое или выполнять код."
                ),
                severity="low",
                weight=15,
                standard_ref="ISO 32000-1 §12.6",
            )
        )

    embedded_summary = deep_analysis.get("embedded_tampering_summary") or {}
    try:
        tampered_count = int(embedded_summary.get("tampered_count") or 0)
    except (TypeError, ValueError):
        tampered_count = 0
    if indicators.get("embedded_image_tampering") or tampered_count > 0:
        try:
            max_risk = int(embedded_summary.get("max_risk_score") or 0)
        except (TypeError, ValueError):
            max_risk = 0
        weight = 35 if max_risk < 60 else 45
        flagged = embedded_summary.get("flagged_items") or []
        findings.append(
            Finding(
                code="embedded_image_tampering",
                title="Следы правки во встроенных изображениях",
                description=(
                    "Криминалистический анализ встроенных изображений/сканов "
                    f"выявил подозрительные объекты: {tampered_count} из "
                    f"{embedded_summary.get('total_analyzed') or 0}. "
                    f"Максимальный балл риска: {max_risk} из 100."
                    + (
                        " Объекты: " + ", ".join(str(item) for item in flagged) + "."
                        if flagged
                        else ""
                    )
                ),
                severity="high",
                weight=weight,
                standard_ref="Визуальная и мета-криминалистика",
            )
        )

    return _build_assessment(findings)


def evaluate_image_risk(analysis: dict) -> RiskAssessment:
    """Оценить риск модификации изображения по результатам ``analyze_image``."""
    exif = analysis.get("exif") or {}
    ela_stats = analysis.get("ela_stats") or {}
    file_type = analysis.get("file_type") or {}
    findings: list[Finding] = []

    editors = exif.get("detected_editors") or []
    software = exif.get("software")
    if editors:
        findings.append(
            Finding(
                code="exif_editor",
                title="В EXIF указан графический редактор",
                description=(
                    "Поле Software содержит: "
                    f"{software or ', '.join(editors)}. "
                    "Изображение проходило обработку в редакторе."
                ),
                severity=_severity_for_weight(45),
                weight=45,
                standard_ref="NIST SP 800-86",
            )
        )

    high_contrast_ratio = float(ela_stats.get("high_contrast_ratio") or 0.0)
    max_error = float(ela_stats.get("max_error") or 0.0)
    if high_contrast_ratio > 6.0 and max_error > 25:
        findings.append(
            Finding(
                code="ela_local_anomaly",
                title="Локальная неоднородность сжатия (ELA)",
                description=(
                    "Карта ELA показывает резко выделяющуюся область: "
                    f"high_contrast_ratio={high_contrast_ratio:.2f}, "
                    f"max_error={max_error:.2f}. Это типично для вставки "
                    "или повторного сжатия фрагмента."
                ),
                severity=_severity_for_weight(30),
                weight=30,
                standard_ref="Визуальный скрининг ELA",
            )
        )

    if not exif.get("has_exif", False):
        findings.append(
            Finding(
                code="missing_exif",
                title="EXIF отсутствует",
                description=(
                    "Метаданные EXIF не найдены. Отсутствие метаданных не является "
                    "доказательством подделки, но снижает проверяемость происхождения."
                ),
                severity=_severity_for_weight(10),
                weight=10,
                standard_ref="RFC 3227",
            )
        )

    if not file_type.get("extension_match", False):
        mismatch = _extension_mismatch_finding(file_type)
        if mismatch is not None:
            findings.append(mismatch)

    metadata = analysis.get("metadata") or {}
    noise_stats = analysis.get("noise_stats") or {}
    ghost_stats = analysis.get("ghost_stats") or {}
    copy_move_stats = analysis.get("copy_move_stats") or {}
    ai_analysis = analysis.get("ai_analysis") or {}

    xmp_block = metadata.get("xmp") or {}
    xmp_editors = list(xmp_block.get("detected_editors") or [])
    new_xmp_editors = [editor for editor in xmp_editors if editor not in editors]
    xmp_history_events = list(xmp_block.get("history") or [])
    if metadata.get("has_xmp_history") or new_xmp_editors:
        xmp_reasons: list[str] = []
        if metadata.get("has_xmp_history"):
            xmp_reasons.append(
                f"событий XMP History: {len(xmp_history_events) or 1}"
            )
        if new_xmp_editors:
            xmp_reasons.append("редакторы в XMP: " + ", ".join(new_xmp_editors))
        findings.append(
            Finding(
                code="xmp_edit_history",
                title="XMP содержит историю редактирования",
                description=(
                    "Метаданные XMP фиксируют редактирование изображения: "
                    + "; ".join(xmp_reasons)
                    + ". История XMP сохраняется даже тогда, когда EXIF уже "
                    "очищен."
                ),
                severity="medium",
                weight=35,
                standard_ref="NIST SP 800-86",
            )
        )

    thumbnail_check = metadata.get("thumbnail_check") or {}
    if thumbnail_check.get("mismatch"):
        similarity = thumbnail_check.get("similarity")
        findings.append(
            Finding(
                code="exif_thumbnail_mismatch",
                title="Встроенная EXIF-миниатюра не совпадает с изображением",
                description=(
                    "Миниатюра из EXIF заметно отличается от основной картинки"
                    + (
                        f" (similarity={float(similarity):.3f})"
                        if isinstance(similarity, (int, float))
                        else ""
                    )
                    + ". Обычно это означает, что изображение заменили или "
                    "отредактировали, не обновив миниатюру."
                ),
                severity="high",
                weight=45,
                standard_ref="EXIF Thumbnail Forensics",
            )
        )

    exif_date_anomaly = metadata.get("date_anomaly")
    if exif_date_anomaly:
        reason = (
            exif_date_anomaly.get("reason")
            if isinstance(exif_date_anomaly, dict)
            else None
        )
        findings.append(
            Finding(
                code="exif_date_anomaly",
                title="Аномалия дат в EXIF",
                description=(
                    "Хронология EXIF нарушена"
                    + (f" (причина: {reason})" if reason else "")
                    + ". Дата изменения предшествует съёмке либо разрыв "
                    "сопровождается следами редактора."
                ),
                severity="medium",
                weight=20,
                standard_ref="NIST SP 800-86",
            )
        )

    ai_markers = metadata.get("ai_generator_markers") or []
    c2pa = metadata.get("c2pa") or {}
    if ai_markers or c2pa.get("ai_generated"):
        ai_details: list[str] = []
        if ai_markers:
            ai_details.append("маркеры: " + ", ".join(str(item) for item in ai_markers))
        if c2pa.get("ai_generated"):
            generator = c2pa.get("claim_generator")
            ai_details.append(
                "C2PA: сгенерировано ИИ"
                + (f" ({generator})" if generator else "")
            )
        findings.append(
            Finding(
                code="ai_generator_metadata",
                title="Метаданные указывают на генерацию ИИ",
                description=(
                    "В метаданных изображения присутствуют признаки "
                    "синтетической генерации: " + "; ".join(ai_details) + "."
                ),
                severity="high",
                weight=45,
                standard_ref="C2PA / PNG Metadata",
            )
        )

    if noise_stats.get("anomalous"):
        findings.append(
            Finding(
                code="noise_inconsistency",
                title="Неоднородный шумовой профиль",
                description=(
                    "Карта шумовых остатков показывает аномально выделяющиеся "
                    f"блоки (max_zscore={float(noise_stats.get('max_zscore') or 0.0):.2f}, "
                    f"доля выбросов={float(noise_stats.get('outlier_block_ratio') or 0.0):.3f}). "
                    "Так выглядит вставка или клонирование фрагмента."
                ),
                severity="medium",
                weight=25,
                standard_ref="Noise Residual Forensics",
            )
        )

    if ghost_stats.get("anomalous"):
        findings.append(
            Finding(
                code="jpeg_ghost_anomaly",
                title="Аномалия JPEG Ghost",
                description=(
                    "Локальная ошибка повторного сжатия сильно неоднородна "
                    f"(contrast_ratio={float(ghost_stats.get('contrast_ratio') or 0.0):.2f}, "
                    f"родное качество≈{ghost_stats.get('best_quality')}). "
                    "Часть изображения, вероятно, сжата с другим качеством."
                ),
                severity="medium",
                weight=25,
                standard_ref="JPEG Ghost Forensics",
            )
        )

    if copy_move_stats.get("anomalous"):
        findings.append(
            Finding(
                code="copy_move_detected",
                title="Обнаружено клонирование (copy-move)",
                description=(
                    "Найдены согласованные пары похожих областей: "
                    f"совпадений={int(copy_move_stats.get('matched_pairs') or 0)}, "
                    f"крупнейший кластер={int(copy_move_stats.get('largest_cluster') or 0)}, "
                    f"кластеров={int(copy_move_stats.get('cluster_count') or 0)}. "
                    "Это признак копирования фрагмента внутри изображения."
                ),
                severity="medium",
                weight=35,
                standard_ref="Copy-Move Forensics",
            )
        )

    trufor = ai_analysis.get("trufor") or {}
    if trufor.get("status") == "ok":
        tamper_probability = trufor.get("tamper_probability")
        regions = trufor.get("suspicious_regions") or []
        max_region_prob = max(
            (float(r.get("max_prob") or 0.0) for r in regions if isinstance(r, dict)),
            default=0.0,
        )
        edited_area_ratio = float(trufor.get("edited_area_ratio") or 0.0)
        if tamper_probability is not None:
            probability = float(tamper_probability)
            if probability >= 0.65:
                findings.append(
                    Finding(
                        code="ai_tampering_detected",
                        title="Нейросетевой детектор: вероятна локальная правка",
                        description=(
                            "Нейросетевой детектор правок оценил вероятность "
                            f"редактирования в {probability * 100:.1f}%. "
                            "Тепловая карта указывает на локальные области правки."
                        ),
                        severity="high",
                        weight=40,
                        standard_ref="Neural Image Forensics",
                    )
                )
            elif 0.45 <= probability < 0.65:
                findings.append(
                    Finding(
                        code="ai_tampering_detected",
                        title="Нейросетевой детектор: пограничная вероятность правки",
                        description=(
                            "Нейросетевой детектор правок оценил вероятность "
                            f"редактирования в {probability * 100:.1f}%. "
                            "Значение находится в пограничном диапазоне."
                        ),
                        severity="medium",
                        weight=20,
                        standard_ref="Neural Image Forensics",
                    )
                )
            elif max_region_prob >= 0.80 and edited_area_ratio >= 0.002:
                findings.append(
                    Finding(
                        code="ai_tampering_detected",
                        title="Нейросетевой детектор: локализованы подозрительные зоны",
                        description=(
                            "На карте локализации выявлены компактные зоны "
                            f"возможной правки (макс. вероятность {max_region_prob * 100:.1f}%, "
                            f"площадь {edited_area_ratio * 100:.2f}%, зон: {len(regions)})."
                        ),
                        severity="medium",
                        weight=20,
                        standard_ref="Neural Image Forensics",
                    )
                )

    ai_generated = ai_analysis.get("ai_generated") or {}
    if ai_generated.get("status") == "ok":
        generated_probability = ai_generated.get("ai_generated_probability")
        if generated_probability is not None:
            probability = float(generated_probability)
            if probability >= 0.75:
                findings.append(
                    Finding(
                        code="ai_generated_detected",
                        title="Классификатор: изображение похоже на ИИ-генерацию",
                        description=(
                            "Вероятность синтетической генерации по данным "
                            f"классификатора: {probability * 100:.1f}%"
                            + (
                                f" (метка: {ai_generated.get('predicted_label')})"
                                if ai_generated.get("predicted_label")
                                else ""
                            )
                            + "."
                        ),
                        severity="medium",
                        weight=35,
                        standard_ref="AI Generation Forensics",
                    )
                )

    return _build_assessment(findings)
