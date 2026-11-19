"""Общая настройка pytest: добавляем корень проекта в путь импорта.

Без этого запуск ``pytest`` из каталога проекта не находит пакет
``fakecheck``, так как pytest добавляет в ``sys.path`` только каталог
самого тестового файла.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
