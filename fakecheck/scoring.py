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

    return _build_assessment(findings)
