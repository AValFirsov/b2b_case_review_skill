"""Deterministic preview and application of safe editorial fixes."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Collection, Iterable, Iterator, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STATE_MACHINE_PATH = ROOT / "references" / "safe-fix-state-machine.json"
DISPLAY_CONTEXT_CODE_POINTS = 48

# Conservative engine limits for untrusted editorial input.  The source cap is
# deliberately well below the CLI's 5 MiB JSON envelope because a snapshot
# repeats text in paragraph records and JSON escaping can expand it further.
MAX_JSON_BYTES = 5 * 1024 * 1024
MAX_SOURCE_CODE_POINTS = 250_000
MAX_PARAGRAPHS = 10_000
MAX_BEFORE_CODE_POINTS = 20_000
MAX_AFTER_CODE_POINTS = 20_000
MAX_FIXES = 200
MAX_RECEIPTS = 200
MAX_FINDINGS = 1_000
MAX_PROTECTED_SPANS = 2_000
MAX_LOCATE_MATCHES = 500
MAX_RESULT_CODE_POINTS = MAX_SOURCE_CODE_POINTS
MAX_RENDER_WORK_CODE_POINTS = 100_000
MAX_DIFF_MATRIX_CELLS = 50_000
MAX_AFTER_EXPANSION_RATIO = 4
MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS = 2_048

_SOURCE_VERSION_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_EXPECTED_TERMINAL_STATUSES = frozenset(
    {"APPLIED", "REJECTED", "STALE", "CONFLICT", "SKIPPED"}
)
_EXPECTED_TRANSITIONS = {
    "PROPOSED": frozenset({"PREVIEWED"}),
    "PREVIEWED": frozenset({"APPROVED", "REJECTED"}),
    "APPROVED": frozenset({"APPLIED", "STALE", "CONFLICT", "SKIPPED"}),
}
_EXPECTED_SOURCE_FINGERPRINT = {
    "algorithm": "SHA-256",
    "encoding": "UTF-8",
    "line_endings": "LF",
    "whitespace_normalization": "NONE",
    "unicode_normalization": "NONE",
    "trimming": "NONE",
}
_FIX_ID_RE = re.compile(r"^FIX-(?=[0-9]*[1-9])[0-9]+$")
_FINDING_ID_RE = re.compile(r"^F-(?=[0-9]*[1-9])[0-9]+$")
_LOCATE_CANDIDATE_ID_RE = re.compile(r"^LOC-(?=[0-9]*[1-9])[0-9]+$")
_URL_CANDIDATE_RE = re.compile(
    r"(?i)(?<![\w@])(?:https?://|ftp://|//|www\.|mailto:|tel:)"
    r"[^\s<>{}\[\]\"'«»]+"
)
_URL_TRAILING_PUNCTUATION = ".,;:!?]}>»”’"
_NUMBER_WORD_VALUES = {
    "ноль": 0,
    "нулевой": 0,
    "нулевая": 0,
    "нулевое": 0,
    "один": 1,
    "одна": 1,
    "одно": 1,
    "одну": 1,
    "одного": 1,
    "одной": 1,
    "одним": 1,
    "одною": 1,
    "первый": 1,
    "первая": 1,
    "первое": 1,
    "первого": 1,
    "первой": 1,
    "два": 2,
    "две": 2,
    "двух": 2,
    "двум": 2,
    "двумя": 2,
    "второй": 2,
    "вторая": 2,
    "второе": 2,
    "второго": 2,
    "три": 3,
    "трёх": 3,
    "трех": 3,
    "тремя": 3,
    "третий": 3,
    "третья": 3,
    "третье": 3,
    "третьего": 3,
    "четыре": 4,
    "четырёх": 4,
    "четырех": 4,
    "четырьмя": 4,
    "четвёртый": 4,
    "четвертый": 4,
    "четвёртая": 4,
    "четвертая": 4,
    "пять": 5,
    "пяти": 5,
    "пятью": 5,
    "пятый": 5,
    "пятая": 5,
    "шесть": 6,
    "шести": 6,
    "шестью": 6,
    "шестой": 6,
    "шестая": 6,
    "семь": 7,
    "семи": 7,
    "семью": 7,
    "седьмой": 7,
    "седьмая": 7,
    "восемь": 8,
    "восьми": 8,
    "восемью": 8,
    "восьмой": 8,
    "восьмая": 8,
    "девять": 9,
    "девяти": 9,
    "девятью": 9,
    "девятый": 9,
    "девятая": 9,
    "десять": 10,
    "десяти": 10,
    "десятью": 10,
    "десятый": 10,
    "десятая": 10,
    "одиннадцать": 11,
    "одиннадцати": 11,
    "одиннадцатью": 11,
    "двенадцать": 12,
    "двенадцати": 12,
    "двенадцатью": 12,
    "тринадцать": 13,
    "тринадцати": 13,
    "тринадцатью": 13,
    "четырнадцать": 14,
    "четырнадцати": 14,
    "четырнадцатью": 14,
    "пятнадцать": 15,
    "пятнадцати": 15,
    "пятнадцатью": 15,
    "шестнадцать": 16,
    "шестнадцати": 16,
    "шестнадцатью": 16,
    "семнадцать": 17,
    "семнадцати": 17,
    "семнадцатью": 17,
    "восемнадцать": 18,
    "восемнадцати": 18,
    "восемнадцатью": 18,
    "девятнадцать": 19,
    "девятнадцати": 19,
    "девятнадцатью": 19,
    "двадцать": 20,
    "двадцати": 20,
    "двадцатью": 20,
    "тридцать": 30,
    "тридцати": 30,
    "тридцатью": 30,
    "сорок": 40,
    "сорока": 40,
    "пятьдесят": 50,
    "пятидесяти": 50,
    "пятьюдесятью": 50,
    "шестьдесят": 60,
    "шестидесяти": 60,
    "шестьюдесятью": 60,
    "семьдесят": 70,
    "семидесяти": 70,
    "семьюдесятью": 70,
    "восемьдесят": 80,
    "восьмидесяти": 80,
    "восемьюдесятью": 80,
    "девяносто": 90,
    "девяноста": 90,
    "сто": 100,
    "ста": 100,
    "двести": 200,
    "двухсот": 200,
    "триста": 300,
    "трёхсот": 300,
    "трехсот": 300,
    "четыреста": 400,
    "четырёхсот": 400,
    "четырехсот": 400,
    "пятьсот": 500,
    "пятисот": 500,
    "шестьсот": 600,
    "шестисот": 600,
    "семьсот": 700,
    "семисот": 700,
    "восемьсот": 800,
    "восьмисот": 800,
    "девятьсот": 900,
    "девятисот": 900,
}
_VULGAR_FRACTION_VALUES = {
    "¼": "0.25",
    "½": "0.5",
    "¾": "0.75",
    "⅐": "0.142857",
    "⅑": "0.111111",
    "⅒": "0.1",
    "⅓": "0.333333",
    "⅔": "0.666667",
    "⅕": "0.2",
    "⅖": "0.4",
    "⅗": "0.6",
    "⅘": "0.8",
    "⅙": "0.166667",
    "⅚": "0.833333",
    "⅛": "0.125",
    "⅜": "0.375",
    "⅝": "0.625",
    "⅞": "0.875",
}
_NUMBER_SCALE_VALUES = {
    "тысяча": 1_000,
    "тысячи": 1_000,
    "тысяч": 1_000,
    "миллион": 1_000_000,
    "миллиона": 1_000_000,
    "миллионов": 1_000_000,
    "миллиард": 1_000_000_000,
    "миллиарда": 1_000_000_000,
    "миллиардов": 1_000_000_000,
}
_NUMBER_WORDS = frozenset(_NUMBER_WORD_VALUES) | frozenset(_NUMBER_SCALE_VALUES)
_NUMBER_WORD_PATTERN = "|".join(
    sorted(map(re.escape, _NUMBER_WORDS), key=len, reverse=True)
)
_NUMBER_WORD_SEQUENCE_PATTERN = (
    rf"(?:{_NUMBER_WORD_PATTERN})"
    rf"(?:[ \u00a0\u202f]+(?:{_NUMBER_WORD_PATTERN}))*"
)
_DIGIT_PATTERN = (
    r"(?:\d{1,3}(?:[ \u00a0\u202f]\d{3})+|\d+)(?:[.,]\d+)?"
    r"|[¼½¾⅐⅑⅒⅓⅔⅕⅖⅗⅘⅙⅚⅛⅜⅝⅞]"
)
_CURRENCY_UNIT_PATTERN = (
    r"руб\.?|рубл(?:ь|я|ей)|доллар(?:а|ов)?|евро|[$€₽£¥]"
)
_UNIT_PATTERN = (
    r"%|процент(?:а|ов|ный|ная|ное|ные)?|"
    r"тыс\.?|тысяч(?:а|и)?|млн\.?|миллион(?:а|ов)?|"
    r"млрд\.?|миллиард(?:а|ов)?|"
    r"мс|ms|с|сек\.?|секунд(?:а|ы)?|мин\.?|минут(?:а|ы)?|"
    r"час(?:а|ов)?|день|дня|дней|недел(?:я|и|ь)|"
    r"месяц(?:а|ев)?|год(?:а|ов)?|лет|"
    r"мм|см|дм|м|км|ml|cm|dm|m|km|"
    r"кг|килограмм(?:а|ов)?|тонн(?:а|ы)?|"
    rf"{_CURRENCY_UNIT_PATTERN}"
)
_QUANTITY_RE = re.compile(
    rf"""
    (?<![\w])
    (?P<sign_before><=|>=|[+\-−±–<>≤≥≈~≠=])?
    \s*
    (?P<currency_prefix>[$€₽£¥])?
    \s*
    (?P<sign_after><=|>=|[+\-−±–<>≤≥≈~≠=])?
    \s*
    (?P<number>
        {_DIGIT_PATTERN}
        |
        (?:{_NUMBER_WORD_SEQUENCE_PATTERN})(?![A-Za-zА-Яа-яЁё])
    )
    (?:
        \s*[–—-]\s*
        (?P<range_number>
            {_DIGIT_PATTERN}
            |
            (?:{_NUMBER_WORD_SEQUENCE_PATTERN})(?![A-Za-zА-Яа-яЁё])
        )
    )?
    (?:\s*(?P<unit>{_UNIT_PATTERN}))?
    (?:\s*(?P<currency_suffix>{_CURRENCY_UNIT_PATTERN}))?
    (?![\w])
    """,
    re.IGNORECASE | re.VERBOSE,
)
_MONTH_FORMS = {
    "январь": "01",
    "января": "01",
    "январе": "01",
    "январю": "01",
    "январём": "01",
    "январем": "01",
    "февраль": "02",
    "февраля": "02",
    "феврале": "02",
    "февралю": "02",
    "февралём": "02",
    "февралем": "02",
    "март": "03",
    "марта": "03",
    "марте": "03",
    "марту": "03",
    "мартом": "03",
    "апрель": "04",
    "апреля": "04",
    "апреле": "04",
    "апрелю": "04",
    "апрелем": "04",
    "май": "05",
    "мая": "05",
    "мае": "05",
    "маю": "05",
    "маем": "05",
    "июнь": "06",
    "июня": "06",
    "июне": "06",
    "июню": "06",
    "июнем": "06",
    "июль": "07",
    "июля": "07",
    "июле": "07",
    "июлю": "07",
    "июлем": "07",
    "август": "08",
    "августа": "08",
    "августе": "08",
    "августу": "08",
    "августом": "08",
    "сентябрь": "09",
    "сентября": "09",
    "сентябре": "09",
    "сентябрю": "09",
    "сентябрём": "09",
    "сентябрем": "09",
    "октябрь": "10",
    "октября": "10",
    "октябре": "10",
    "октябрю": "10",
    "октябрём": "10",
    "октябрем": "10",
    "ноябрь": "11",
    "ноября": "11",
    "ноябре": "11",
    "ноябрю": "11",
    "ноябрём": "11",
    "ноябрем": "11",
    "декабрь": "12",
    "декабря": "12",
    "декабре": "12",
    "декабрю": "12",
    "декабрём": "12",
    "декабрем": "12",
}
_MONTH_PATTERN = "|".join(
    sorted(map(re.escape, _MONTH_FORMS), key=len, reverse=True)
)
_TEMPORAL_PREFIX_PATTERN = (
    r"(?:в\s+течение|за|на|в|во|с|со|до|по|через|после|перед)"
)
_MONTH_RE = re.compile(
    rf"(?iu)(?<![\w])(?:(?P<prefix>{_TEMPORAL_PREFIX_PATTERN})\s+)?"
    rf"(?P<month>{_MONTH_PATTERN})(?![\w])"
)
_QUARTER_RE = re.compile(
    r"(?iu)(?<![\w])"
    r"(?P<value>[IVX]{1,5}|\d+|перв\w*|втор\w*|трет\w*|четв[её]рт\w*)"
    r"\s+(?P<unit>квартал\w*)(?![\w])"
)
_HALF_YEAR_RE = re.compile(
    r"(?iu)(?<![\w])"
    r"(?P<value>[IVX]{1,5}|\d+|перв\w*|втор\w*)"
    r"\s+(?P<unit>полугоди\w*|полгода)(?![\w])"
)
_TEMPORAL_UNIT_RE = re.compile(
    rf"(?iu)(?<![\w])(?:(?P<prefix>{_TEMPORAL_PREFIX_PATTERN})\s+)?"
    r"(?:(?P<qualifier>прошл\w*|текущ\w*|следующ\w*|"
    r"предыдущ\w*|последн\w*|ближайш\w*)\s+)?"
    r"(?P<unit>секунд\w*|минут\w*|час\w*|сутк\w*|"
    r"день|дня|дней|недел\w*|месяц\w*|"
    r"квартал\w*|полугоди\w*|полгода|год|года|лет)(?![\w])"
)
_NUMERIC_DATE_RE = re.compile(
    r"(?<![\w])(?P<day>0?[1-9]|[12]\d|3[01])[./-]"
    r"(?P<month>0?[1-9]|1[0-2])[./-](?P<year>\d{2}|\d{4})(?![\w])"
)
_RELATIVE_DATE_RE = re.compile(
    r"(?iu)(?<![\w])(?:сегодня|вчера|завтра|послезавтра|"
    r"позавчера|сейчас)(?![\w])"
)
_FREQUENCY_RE = re.compile(
    r"(?iu)(?<![\w])(?:ежечасно|ежедневно|еженедельно|"
    r"ежемесячно|ежеквартально|ежегодно)(?![\w])"
)
_DIRECT_QUOTE_RE = re.compile(r"«[^»\n]+»|“[^”\n]+”|\"[^\"\n]+\"")
_ALL_CAPS_ENTITY_RE = re.compile(
    r"(?<![\w])(?:[A-ZА-ЯЁ][A-ZА-ЯЁ0-9&.-]{1,})(?![\w])"
)
_LATIN_TITLECASE_ENTITY_RE = re.compile(
    r"(?<![\w])(?:[A-Z][A-Za-z0-9&.-]{2,})(?![\w])"
)
_CAMELCASE_ENTITY_RE = re.compile(
    r"(?<![\w])(?:[A-ZА-ЯЁ][A-Za-zА-Яа-яЁё0-9&.-]*"
    r"[A-ZА-ЯЁ][A-Za-zА-Яа-яЁё0-9&.-]*)(?![\w])"
)
_MULTIWORD_ENTITY_RE = re.compile(
    r"(?<![\w])(?:[A-ZА-ЯЁ][A-Za-zА-Яа-яЁё0-9&.-]+)"
    r"(?:\s+(?:[A-ZА-ЯЁ][A-Za-zА-Яа-яЁё0-9&.-]+))+(?![\w])"
)
_CODE_SPAN_RE = re.compile(r"`[^`\n]+`")
_STRONG_CONTENT_MARKER_RE = re.compile(
    r"(?iu)\b(?:"
    r"гарант\w*|безошибоч\w*|без\s+сбоев|всегда|никогда|"
    r"благодаря|прив[её]л\w*|обуслов\w*|обеспеч\w*|"
    r"увелич\w*|сократ\w*|сниз\w*|вырос\w*|рост\w*|"
    r"лучш\w*|единственн\w*|безопас\w*|над[её]ж\w*|"
    r"круглосуточ\w*|доказ\w*|исключ\w*|ошиб\w*|"
    r"прибыл\w*|выруч\w*|доход\w*|эконом\w*|"
    r"эффектив\w*|лидер\w*|безотказ\w*"
    r")\b"
)
_HORIZONTAL_WHITESPACE_RE = re.compile(r"[ \t\u00a0\u202f]+")
_REMOVAL_SAFETY_CLASSES = frozenset(
    {"REMOVE_UNSUPPORTED_PART", "REMOVE_UNSUPPORTED_CLAIM"}
)
_ALLOWED_SAFETY_CLASSES = frozenset(
    {
        "TYPOGRAPHY_ONLY",
        "LANGUAGE_UNAMBIGUOUS",
        "ADD_EXISTING_ATTRIBUTION",
        "WEAKEN_TO_SUPPORTED",
        "REMOVE_UNSUPPORTED_PART",
        "REMOVE_UNSUPPORTED_CLAIM",
    }
)
_DETERMINISTIC_SAFETY_CLASSES = frozenset(
    {
        "TYPOGRAPHY_ONLY",
        "REMOVE_UNSUPPORTED_CLAIM",
    }
)
_SEMANTIC_CONFIRMATION_SAFETY_CLASSES = frozenset(
    {
        "LANGUAGE_UNAMBIGUOUS",
        "ADD_EXISTING_ATTRIBUTION",
        "WEAKEN_TO_SUPPORTED",
        "REMOVE_UNSUPPORTED_PART",
    }
)
_ALLOWED_ELIGIBILITY = frozenset(
    {"SAFE", "NEEDS_DATA", "NEEDS_DECISION", "UNSAFE"}
)
_ALLOWED_FIX_STATUSES = frozenset(
    {
        "PROPOSED",
        "PREVIEWED",
        "APPROVED",
        "APPLIED",
        "SKIPPED",
        "REJECTED",
        "STALE",
        "CONFLICT",
    }
)
_EXPECTED_PRECONDITION_IDS = {
    "PROPOSED->PREVIEWED": ["PREVIEW-01", "PREVIEW-02"],
    "PREVIEWED->APPROVED": [
        "APPROVE-01",
        "APPROVE-02",
        "APPROVE-03",
    ],
    "PREVIEWED->REJECTED": ["REJECT-01"],
    "APPROVED->APPLIED": [
        f"APPLY-{number:02d}" for number in range(1, 12)
    ],
    "APPROVED->STALE": ["STALE-01", "STALE-02"],
    "APPROVED->CONFLICT": ["CONFLICT-01", "CONFLICT-02"],
    "APPROVED->SKIPPED": ["SKIP-01"],
}


class ValidationError(ValueError):
    """Raised when an artifact or safe-fix record violates the contract."""


class LimitExceededError(ValidationError):
    """Raised when untrusted input exceeds a quantitative engine limit."""

    code = "LIMIT_EXCEEDED"

    def __init__(
        self,
        field: str,
        limit: int,
        actual: int,
        unit: str,
    ) -> None:
        self.field = field
        self.limit = limit
        self.actual = actual
        self.unit = unit
        super().__init__(
            f"{field} exceeds limit {limit} {unit}: actual {actual}"
        )

    def to_dict(self) -> dict[str, str | int]:
        """Return the stable machine-readable error payload."""
        return {
            "code": self.code,
            "field": self.field,
            "limit": self.limit,
            "actual": self.actual,
            "unit": self.unit,
        }


class InvalidTransitionError(ValidationError):
    """Raised when a state transition is not allowed."""


class UnknownFixError(ValidationError):
    """Raised when a requested fix ID does not exist."""


class UnknownFindingError(ValidationError):
    """Raised when a fix references an unknown finding."""


class SourceFormatError(ValidationError):
    """Raised when source text does not use the required exact format."""


class StaleFixError(ValidationError):
    """Raised when a fix no longer resolves against its source version."""


class FixConflictError(ValidationError):
    """Raised when a locator or a batch of fixes is ambiguous."""


class ProtectedFragmentError(ValidationError):
    """Raised when a fix would alter a protected source span."""


class UnsafeContentChangeError(ValidationError):
    """Raised when a supposedly safe fix introduces unsupported content."""


def _enforce_collection_limit(
    values: Collection[object],
    field: str,
    limit: int,
    unit: str,
) -> None:
    actual = len(values)
    if actual > limit:
        raise LimitExceededError(field, limit, actual, unit)


def _enforce_text_limit(
    value: str,
    field: str,
    limit: int,
) -> None:
    actual = len(value)
    if actual > limit:
        raise LimitExceededError(
            field,
            limit,
            actual,
            "code_points",
        )


def _enforce_after_expansion_limit(before: str, after: str) -> None:
    expansion_limit = max(
        len(before) * MAX_AFTER_EXPANSION_RATIO,
        len(before) + MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS,
    )
    if len(after) > expansion_limit:
        raise LimitExceededError(
            "fix.after.expansion",
            expansion_limit,
            len(after),
            "code_points",
        )


@dataclass(frozen=True)
class SourceMaterial:
    """Canonical extracted text plus an explicit input-basis declaration."""

    text: str
    input_type: str
    extraction_basis: str
    excluded_regions: tuple[str, ...] = ()

    @classmethod
    def from_text(cls, text: str) -> "SourceMaterial":
        return cls(
            text=text,
            input_type="TEXT",
            extraction_basis="USER_TEXT",
        )

    @classmethod
    def from_docx_text(cls, text: str) -> "SourceMaterial":
        return cls(
            text=text,
            input_type="DOCX",
            extraction_basis="EXTRACTED_TEXT",
        )

    @classmethod
    def from_url_author_text(cls, text: str) -> "SourceMaterial":
        return cls(
            text=text,
            input_type="URL",
            extraction_basis="EXTRACTED_AUTHOR_TEXT",
            excluded_regions=(
                "NAVIGATION",
                "FOOTER",
                "RECOMMENDATIONS",
                "GLOBAL_PROMO_BLOCKS",
            ),
        )


@dataclass(frozen=True)
class SafeFixStateMachine:
    """Validated state-machine contract loaded from JSON."""

    schema_version: str
    skill_release: str
    cli_wire_schema_version: str
    initial_status: str
    terminal_statuses: frozenset[str]
    transitions: Mapping[str, frozenset[str]]

    def transition(self, current_status: str, target_status: str) -> str:
        """Return the target status when the transition is allowed."""
        if current_status in self.terminal_statuses:
            raise InvalidTransitionError(
                f"{current_status} is terminal and cannot transition"
            )

        allowed = self.transitions.get(current_status, frozenset())
        if target_status not in allowed:
            raise InvalidTransitionError(
                f"Transition {current_status} -> {target_status} is not allowed"
            )
        return target_status


@dataclass(frozen=True)
class ParagraphLocator:
    """A 1-based paragraph locator with an exact substring occurrence."""

    paragraph: int
    exact: str
    occurrence: int

    @classmethod
    def from_value(
        cls,
        value: object,
        before: str,
    ) -> "ParagraphLocator":
        if not isinstance(value, Mapping):
            raise ValidationError("fix.locator must be an object from locate")
        return cls.from_mapping(value)

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> "ParagraphLocator":
        unknown = set(data) - {"paragraph", "exact", "occurrence"}
        if unknown:
            joined = ", ".join(sorted(unknown))
            raise ValidationError(f"locator has unknown fields: {joined}")
        paragraph = data.get("paragraph")
        exact = data.get("exact")
        occurrence = data.get("occurrence")

        if isinstance(paragraph, bool) or not isinstance(paragraph, int):
            raise ValidationError("locator.paragraph must be an integer")
        if paragraph < 1:
            raise ValidationError("locator.paragraph must be 1-based")
        if not isinstance(exact, str) or not exact:
            raise ValidationError("locator.exact must be a non-empty string")
        _enforce_text_limit(
            exact,
            "locator.exact",
            MAX_BEFORE_CODE_POINTS,
        )
        if "\r" in exact:
            raise ValidationError("locator.exact must use LF line endings")
        if isinstance(occurrence, bool) or not isinstance(occurrence, int):
            raise ValidationError("locator.occurrence must be an integer from locate")
        if occurrence < 1:
            raise ValidationError("locator.occurrence must be 1-based")

        return cls(paragraph=paragraph, exact=exact, occurrence=occurrence)


@dataclass(frozen=True)
class ProtectedSpan:
    """A half-open source range that safe fixes must not alter."""

    start: int
    end: int
    kind: str


@dataclass(frozen=True)
class QuantityAtom:
    """A normalized quantitative expression with source-relative bounds."""

    start: int
    end: int
    normalized: str


@dataclass(frozen=True)
class TemporalAtom:
    """A normalized date or period expression with source-relative bounds."""

    start: int
    end: int
    normalized: str


@dataclass(frozen=True)
class LocationCandidate:
    """A locate-produced exact match that can be bound to a fix card."""

    candidate_id: str
    locator: ParagraphLocator
    context_before: str
    exact: str
    context_after: str
    binding_digest: str


@dataclass(frozen=True)
class SafeFix:
    """A validated safe-fix card."""

    id: str
    finding_id: str
    source_version: str
    locator: ParagraphLocator
    before: str
    after: str
    safety_class: str
    eligibility: str
    status: str
    locate_candidate_id: str
    locate_binding_digest: str

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> "SafeFix":
        allowed_fields = {
            "id",
            "finding_id",
            "source_version",
            "locator",
            "before",
            "after",
            "safety_class",
            "eligibility",
            "status",
            "locate_candidate_id",
            "locate_binding_digest",
        }
        unknown = set(data) - allowed_fields
        if unknown:
            joined = ", ".join(sorted(unknown))
            raise ValidationError(f"fix has unknown fields: {joined}")
        values = {
            key: _require_string(data, key)
            for key in (
                "id",
                "finding_id",
                "source_version",
                "before",
                "after",
                "safety_class",
                "eligibility",
                "status",
                "locate_candidate_id",
                "locate_binding_digest",
            )
        }
        _enforce_text_limit(
            values["before"],
            "fix.before",
            MAX_BEFORE_CODE_POINTS,
        )
        _enforce_text_limit(
            values["after"],
            "fix.after",
            MAX_AFTER_CODE_POINTS,
        )
        _enforce_after_expansion_limit(values["before"], values["after"])
        locator = ParagraphLocator.from_value(data.get("locator"), values["before"])

        if not _SOURCE_VERSION_RE.fullmatch(values["source_version"]):
            raise ValidationError(
                "source_version must be sha256 followed by 64 lowercase hex digits"
            )
        if not _FIX_ID_RE.fullmatch(values["id"]):
            raise ValidationError("fix.id must match FIX-<positive integer>")
        if not _FINDING_ID_RE.fullmatch(values["finding_id"]):
            raise ValidationError(
                "fix.finding_id must match F-<positive integer>"
            )
        if not _LOCATE_CANDIDATE_ID_RE.fullmatch(
            values["locate_candidate_id"]
        ):
            raise ValidationError(
                "fix.locate_candidate_id must match LOC-<positive integer>"
            )
        if not _SOURCE_VERSION_RE.fullmatch(
            values["locate_binding_digest"]
        ):
            raise ValidationError(
                "fix.locate_binding_digest must be a SHA-256 digest"
            )
        if not values["before"]:
            raise ValidationError("fix.before must be non-empty")
        if values["before"] == values["after"]:
            raise ValidationError("fix.after must change the source fragment")
        if "\r" in values["before"] or "\r" in values["after"]:
            raise ValidationError("fix text must use LF line endings")
        if values["before"] != locator.exact:
            raise ValidationError("fix.before must equal locator.exact")
        if values["safety_class"] not in _ALLOWED_SAFETY_CLASSES:
            raise ValidationError(
                f"unknown safety_class: {values['safety_class']}"
            )
        if values["eligibility"] not in _ALLOWED_ELIGIBILITY:
            raise ValidationError(
                f"unknown eligibility: {values['eligibility']}"
            )
        if values["status"] not in _ALLOWED_FIX_STATUSES:
            raise ValidationError(f"unknown fix status: {values['status']}")

        return cls(locator=locator, **values)


@dataclass(frozen=True)
class ResolvedClaimSpan:
    """A claim boundary taken from the linked finding and resolved at preview."""

    scope: str
    start: int
    end: int
    text_digest: str


@dataclass(frozen=True)
class DisplayContext:
    """Human-readable source context bound to a preview receipt."""

    candidate_id: str
    paragraph_lead: str
    context_before: str
    exact: str
    context_after: str


@dataclass(frozen=True)
class ResolvedFix:
    """Integrity receipt for a previewed or approved resolved fix."""

    fix: SafeFix
    start: int
    end: int
    payload_digest: str = ""
    protected_manifest_digest: str = ""
    claim_span: ResolvedClaimSpan | None = None
    source_contract_digest: str = ""
    semantic_confirmed: bool = False
    display_context: DisplayContext | None = None


@dataclass(frozen=True)
class FixOutcome:
    """The terminal result for one attempted fix."""

    fix: SafeFix
    start: int | None
    end: int | None
    message: str


@dataclass(frozen=True)
class ApplyResult:
    """Updated source text and per-fix terminal outcomes."""

    text: str
    source_version: str
    outcomes: tuple[FixOutcome, ...]


def load_state_machine(
    path: str | Path = DEFAULT_STATE_MACHINE_PATH,
) -> SafeFixStateMachine:
    """Load and strictly validate the v2.0 state-machine JSON."""
    machine_path = Path(path)
    try:
        with machine_path.open("r", encoding="utf-8", newline="") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ValidationError(f"Cannot read state machine: {machine_path}") from exc

    if "\r" in raw:
        raise ValidationError("State-machine JSON must use LF line endings")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid state-machine JSON: {exc}") from exc
    if not isinstance(data, Mapping):
        raise ValidationError("State-machine JSON root must be an object")

    schema_version = _require_string(data, "schema_version")
    skill_release = _require_string(data, "skill_release")
    cli_wire_schema_version = _require_string(
        data,
        "cli_wire_schema_version",
    )
    initial_status = _require_string(data, "initial_status")
    terminal_statuses = _string_set(data.get("terminal_statuses"), "terminal_statuses")
    transitions = _parse_transitions(data.get("transitions"))

    if schema_version != "2.0":
        raise ValidationError("State-machine schema_version must be 2.0")
    if skill_release != "1.3.0":
        raise ValidationError("State-machine skill_release must be 1.3.0")
    if cli_wire_schema_version != "1.2.0":
        raise ValidationError(
            "State-machine cli_wire_schema_version must be 1.2.0"
        )

    quantitative_limits = data.get("quantitative_limits")
    expected_quantitative_limits = {
        "error_code": LimitExceededError.code,
        "max_json_bytes": MAX_JSON_BYTES,
        "max_source_code_points": MAX_SOURCE_CODE_POINTS,
        "max_paragraphs": MAX_PARAGRAPHS,
        "max_before_code_points": MAX_BEFORE_CODE_POINTS,
        "max_after_code_points": MAX_AFTER_CODE_POINTS,
        "max_fixes": MAX_FIXES,
        "max_receipts": MAX_RECEIPTS,
        "max_findings": MAX_FINDINGS,
        "max_protected_spans": MAX_PROTECTED_SPANS,
        "max_locate_matches": MAX_LOCATE_MATCHES,
        "max_result_code_points": MAX_RESULT_CODE_POINTS,
        "max_render_work_code_points": MAX_RENDER_WORK_CODE_POINTS,
        "max_diff_matrix_cells": MAX_DIFF_MATRIX_CELLS,
        "enforcement": (
            "STREAMING_BEFORE_OUTPUT_WITH_PRE_MATERIALIZATION_WORK_CAP"
        ),
        "error_fields": ["code", "field", "limit", "actual", "unit"],
    }
    if not isinstance(quantitative_limits, Mapping) or any(
        quantitative_limits.get(key) != expected
        for key, expected in expected_quantitative_limits.items()
    ):
        raise ValidationError("quantitative_limits are incompatible")
    expected_expansion = {
        "ratio": MAX_AFTER_EXPANSION_RATIO,
        "allowance_code_points": (
            MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS
        ),
        "formula": (
            "min(max_after_code_points, max(ratio * len(before), "
            "len(before) + allowance_code_points))"
        ),
    }
    if quantitative_limits.get("after_expansion") != expected_expansion:
        raise ValidationError("quantitative_limits.after_expansion is incompatible")
    if initial_status != "PROPOSED":
        raise ValidationError("State-machine initial_status must be PROPOSED")
    if terminal_statuses != _EXPECTED_TERMINAL_STATUSES:
        raise ValidationError(
            "terminal_statuses must contain APPLIED, REJECTED, STALE, "
            "CONFLICT and SKIPPED"
        )

    non_empty_transitions = {
        source: targets for source, targets in transitions.items() if targets
    }
    if non_empty_transitions != _EXPECTED_TRANSITIONS:
        raise ValidationError(
            "State-machine transitions do not match the canonical contract"
        )
    for terminal_status in terminal_statuses:
        if transitions.get(terminal_status):
            raise ValidationError(
                f"Terminal status {terminal_status} cannot have outgoing transitions"
            )

    source_fingerprint = data.get("source_fingerprint")
    if not isinstance(source_fingerprint, Mapping):
        raise ValidationError("source_fingerprint must be an object")
    for key, expected in _EXPECTED_SOURCE_FINGERPRINT.items():
        if source_fingerprint.get(key) != expected:
            raise ValidationError(
                f"source_fingerprint.{key} must be {expected!r}"
            )
    input_basis = source_fingerprint.get("input_basis")
    expected_input_basis = {
        "TEXT": ("USER_TEXT", []),
        "DOCX": ("EXTRACTED_TEXT", []),
        "URL": (
            "EXTRACTED_AUTHOR_TEXT",
            [
                "NAVIGATION",
                "FOOTER",
                "RECOMMENDATIONS",
                "GLOBAL_PROMO_BLOCKS",
            ],
        ),
    }
    if not isinstance(input_basis, Mapping):
        raise ValidationError("source_fingerprint.input_basis must be an object")
    for input_type, (content, excluded_regions) in expected_input_basis.items():
        basis = input_basis.get(input_type)
        if (
            not isinstance(basis, Mapping)
            or basis.get("content") != content
            or basis.get("excluded_regions") != excluded_regions
        ):
            raise ValidationError(
                f"{input_type} fingerprint input basis is incompatible"
            )

    locator_contract = data.get("locator_contract")
    if not isinstance(locator_contract, Mapping):
        raise ValidationError("locator_contract must be an object")
    if locator_contract.get("type") != "PARAGRAPH":
        raise ValidationError("locator_contract.type must be PARAGRAPH")
    if locator_contract.get("index_base") != 1:
        raise ValidationError("locator_contract.index_base must be 1")
    if locator_contract.get("format") != "OBJECT_FROM_LOCATE":
        raise ValidationError("locator_contract.format is incompatible")
    supported_forms = locator_contract.get("supported_forms")
    object_form = (
        supported_forms.get("object")
        if isinstance(supported_forms, Mapping)
        else None
    )
    if (
        not isinstance(object_form, Mapping)
        or set(supported_forms) != {"object"}
        or object_form.get("required_fields")
        != ["paragraph", "exact", "occurrence"]
        or object_form.get("optional_fields") != []
        or object_form.get("paragraph_index_base") != 1
        or object_form.get("occurrence_index_base") != 1
        or object_form.get("matching") != "EXACT"
    ):
        raise ValidationError("object locator contract is incompatible")
    if (
        locator_contract.get("zero_matches_result") != "STALE"
        or locator_contract.get("missing_occurrence_result") != "REJECT"
        or locator_contract.get("explicit_occurrence_result")
        != "SELECT_DECLARED_EXACT_MATCH"
        or locator_contract.get("candidate_generation") != "CLI_LOCATE_ONLY"
        or locator_contract.get("candidate_fields")
        != [
            "candidate_id",
            "locator",
            "context_before",
            "exact",
            "context_after",
            "binding_digest",
        ]
        or locator_contract.get("display_context_code_points")
        != DISPLAY_CONTEXT_CODE_POINTS
        or locator_contract.get("preview_recomputes_display_context")
        is not True
        or locator_contract.get("fix_binding_fields")
        != ["locate_candidate_id", "locate_binding_digest"]
        or locator_contract.get("binding_digest_fields")
        != [
            "source_version",
            "candidate_id",
            "locator",
            "context_before",
            "context_after",
        ]
        or locator_contract.get("preview_requires_exact_candidate_binding")
        is not True
    ):
        raise ValidationError("locator result policy is incompatible")
    protected_policy = data.get("protected_span_policy")
    if (
        not isinstance(protected_policy, Mapping)
        or protected_policy.get("caller_annotation_required") is not True
        or protected_policy.get("automatic_kinds")
        != [
            "URL",
            "DIRECT_QUOTE",
            "POTENTIAL_ENTITY",
            "CODE_OR_IDENTIFIER",
        ]
        or protected_policy.get("normalized_kinds")
        != {"CONFIRMED_QUANTITY": "PRESERVE_NORMALIZED_VALUE"}
        or protected_policy.get("coordinate_space") != "CANONICAL_LF_TEXT"
        or protected_policy.get("index_unit") != "UNICODE_CODE_POINT"
    ):
        raise ValidationError("protected_span_policy is incompatible")
    overlap_policy = protected_policy.get("overlap_policy")
    if (
        not isinstance(overlap_policy, Mapping)
        or overlap_policy.get("partial_overlap") != "REJECT"
        or overlap_policy.get("fully_contained")
        != "PRESERVE_EXACT_TEXT_ORDER"
        or overlap_policy.get("manifest_locked_after_preview") is not True
    ):
        raise ValidationError("protected overlap policy is incompatible")

    receipt_policy = data.get("preview_receipt_policy")
    if (
        not isinstance(receipt_policy, Mapping)
        or receipt_policy.get("hash_algorithm") != "SHA-256"
        or receipt_policy.get("approval_input") != "PREVIEW_RECEIPT_ONLY"
        or receipt_policy.get("approval_confirmation")
        != "EXPLICIT_FIX_ID_LIST"
        or receipt_policy.get("application_input")
        != "APPROVED_PREVIEW_RECEIPT_ONLY"
        or receipt_policy.get("protected_manifest_reuse")
        != "EXACT_DIGEST_MATCH"
        or receipt_policy.get("display_context_source")
        != "CLI_RESOLVED_SPAN"
        or receipt_policy.get("display_context_receipt_binding")
        != "EXACT_DIGEST_MATCH"
        or receipt_policy.get("display_context_fields")
        != [
            "candidate_id",
            "paragraph_lead",
            "context_before",
            "exact",
            "context_after",
        ]
    ):
        raise ValidationError("preview receipt policy is incompatible")

    claim_span_contract = data.get("finding_claim_span_contract")
    if (
        not isinstance(claim_span_contract, Mapping)
        or claim_span_contract.get("required_for_all_removals") is not True
        or claim_span_contract.get("required_for_removed_quantity") is not True
        or claim_span_contract.get("required_for_removed_date_or_period")
        is not True
        or claim_span_contract.get("field") != "finding.claim_span"
        or claim_span_contract.get("support_field")
        != "finding.claim_support"
        or claim_span_contract.get("scopes") != ["CLAIM", "SUBCLAIM"]
    ):
        raise ValidationError("finding claim-span contract is incompatible")
    complete_claim = claim_span_contract.get("complete_claim")
    subclaim = claim_span_contract.get("subclaim")
    if (
        not isinstance(complete_claim, Mapping)
        or complete_claim.get("allowed_support")
        != ["NOT_SUPPORTED_IN_PACKAGE"]
        or complete_claim.get("fix_span_equals_claim_span") is not True
        or complete_claim.get("complete_paragraph_required") is not True
        or complete_claim.get("after_exactly_empty") is not True
        or not isinstance(subclaim, Mapping)
        or subclaim.get("allowed_support")
        != [
            "PARTIALLY_SUPPORTED_IN_PACKAGE",
            "NOT_SUPPORTED_IN_PACKAGE",
        ]
        or subclaim.get("exact_contiguous_deletion") is not True
        or subclaim.get("other_content_changes")
        != "BOUNDARY_CLEANUP_ONLY"
        or subclaim.get("boundary_cleanup_allowlist")
        != [
            "HORIZONTAL_WHITESPACE_AT_JOIN",
            "SPACE_BEFORE_EXISTING_PUNCTUATION",
        ]
        or subclaim.get("semantic_confirmation_required") is not True
    ):
        raise ValidationError("finding support contract is incompatible")

    content_guard = data.get("content_guard")
    if (
        not isinstance(content_guard, Mapping)
        or content_guard.get("quantity_equivalence")
        != "NORMALIZED_VALUE_AND_UNIT"
        or content_guard.get("date_period_equivalence")
        != "NORMALIZED_VALUE"
        or content_guard.get("paragraph_boundary_policy")
        != "PRESERVE_NEWLINE_RUN_STRUCTURE"
        or content_guard.get("language_unambiguous_policy")
        != "NO_LEXICAL_ADDITION_AND_MAX_EDIT_DISTANCE_2"
        or content_guard.get("typography_only_policy") != "ALLOWLIST_ONLY"
        or content_guard.get("typography_only_allowlist")
        != ["EXISTING_HORIZONTAL_WHITESPACE_RUN_NORMALIZATION"]
        or content_guard.get("typography_whitespace_boundary_change")
        != "REJECT"
        or content_guard.get("typography_punctuation_change") != "REJECT"
        or content_guard.get("unknown_semantic_change")
        != "REQUIRE_EXPLICIT_PREVIEW_AND_DECLARED_SUPPORT"
    ):
        raise ValidationError("content_guard is incompatible")

    semantic_policy = data.get("semantic_confirmation_policy")
    if (
        not isinstance(semantic_policy, Mapping)
        or semantic_policy.get("deterministic_safety_classes")
        != sorted(_DETERMINISTIC_SAFETY_CLASSES)
        or semantic_policy.get("editorial_safety_classes")
        != sorted(_SEMANTIC_CONFIRMATION_SAFETY_CLASSES)
        or semantic_policy.get("preview_eligibility") != "NEEDS_DECISION"
        or semantic_policy.get("legacy_safe_input")
        != "DOWNGRADE_TO_NEEDS_DECISION"
        or semantic_policy.get("approval_confirmation")
        != "EXPLICIT_SEMANTIC_CONFIRMED_FIX_ID_LIST"
        or semantic_policy.get("receipt_binding") is not True
        or semantic_policy.get("application_requires_confirmation") is not True
        or semantic_policy.get("supported_replacement_field")
        != "finding.supported_replacement"
        or semantic_policy.get("attribution_source_policy")
        != "ONE_CONTIGUOUS_ADDED_TOKEN_RUN_PRESENT_IN_SOURCE"
    ):
        raise ValidationError("semantic_confirmation_policy is incompatible")

    preconditions = data.get("preconditions")
    if not isinstance(preconditions, Mapping):
        raise ValidationError("preconditions must be an object")
    for transition, expected_ids in _EXPECTED_PRECONDITION_IDS.items():
        items = preconditions.get(transition)
        if not isinstance(items, list) or [
            item.get("id") if isinstance(item, Mapping) else None
            for item in items
        ] != expected_ids:
            raise ValidationError(
                f"preconditions for {transition} are incompatible"
            )

    fix_card = data.get("fix_card_contract")
    if not isinstance(fix_card, Mapping):
        raise ValidationError("fix_card_contract must be an object")
    expected_fix_fields = [
        "id",
        "finding_id",
        "source_version",
        "locator",
        "locate_candidate_id",
        "locate_binding_digest",
        "before",
        "after",
        "safety_class",
        "eligibility",
        "status",
    ]
    if fix_card.get("required_fields") != expected_fix_fields:
        raise ValidationError("fix_card_contract fields are incompatible")
    if fix_card.get("additional_properties") is not False:
        raise ValidationError(
            "fix_card_contract must reject additional properties"
        )
    field_rules = fix_card.get("field_rules")
    if not isinstance(field_rules, Mapping):
        raise ValidationError("fix_card_contract.field_rules must be an object")
    id_rule = field_rules.get("id")
    finding_id_rule = field_rules.get("finding_id")
    locate_id_rule = field_rules.get("locate_candidate_id")
    locate_digest_rule = field_rules.get("locate_binding_digest")
    if (
        not isinstance(id_rule, Mapping)
        or id_rule.get("pattern") != _FIX_ID_RE.pattern
    ):
        raise ValidationError("fix ID pattern is incompatible")
    if (
        not isinstance(finding_id_rule, Mapping)
        or finding_id_rule.get("pattern") != _FINDING_ID_RE.pattern
    ):
        raise ValidationError("finding ID pattern is incompatible")
    if (
        not isinstance(locate_id_rule, Mapping)
        or locate_id_rule.get("pattern") != _LOCATE_CANDIDATE_ID_RE.pattern
    ):
        raise ValidationError("locate candidate ID pattern is incompatible")
    if (
        not isinstance(locate_digest_rule, Mapping)
        or locate_digest_rule.get("pattern") != _SOURCE_VERSION_RE.pattern
    ):
        raise ValidationError("locate binding digest pattern is incompatible")

    return SafeFixStateMachine(
        schema_version=schema_version,
        skill_release=skill_release,
        cli_wire_schema_version=cli_wire_schema_version,
        initial_status=initial_status,
        terminal_statuses=terminal_statuses,
        transitions=transitions,
    )


def calculate_source_version(source: SourceMaterial) -> str:
    """Return SHA-256 after converting only CRLF and CR line endings to LF."""
    source_material = _validate_source_material(source)
    canonical_text = _canonicalize_source_text(source_material.text)
    try:
        encoded = canonical_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SourceFormatError("Source text is not valid UTF-8") from exc
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def locate_candidates(
    source: SourceMaterial,
    before: str,
) -> tuple[LocationCandidate, ...]:
    """Return bounded exact canonical matches with integrity bindings."""
    source_material = _validate_source_material(source)
    if not isinstance(before, str) or not before:
        raise ValidationError("before must be a non-empty string")
    _enforce_text_limit(
        before,
        "locate.before",
        MAX_BEFORE_CODE_POINTS,
    )
    if "\r" in before:
        raise ValidationError("before must use LF line endings")

    source_text = _canonicalize_source_text(source_material.text)
    canonical_material = replace(source_material, text=source_text)
    source_version = calculate_source_version(canonical_material)
    candidates: list[LocationCandidate] = []
    for paragraph_number, (paragraph_start, paragraph_end) in enumerate(
        paragraph_spans(source_text),
        start=1,
    ):
        paragraph_text = source_text[paragraph_start:paragraph_end]
        for occurrence, relative_start in enumerate(
            _exact_occurrences(paragraph_text, before),
            start=1,
        ):
            match_count = len(candidates) + 1
            if match_count > MAX_LOCATE_MATCHES:
                raise LimitExceededError(
                    "locate.matches",
                    MAX_LOCATE_MATCHES,
                    match_count,
                    "matches",
                )
            relative_end = relative_start + len(before)
            candidate_id = f"LOC-{match_count:02d}"
            locator = ParagraphLocator(
                paragraph=paragraph_number,
                exact=before,
                occurrence=occurrence,
            )
            context_before = paragraph_text[
                max(0, relative_start - DISPLAY_CONTEXT_CODE_POINTS)
                : relative_start
            ]
            context_after = paragraph_text[
                relative_end
                : min(
                    len(paragraph_text),
                    relative_end + DISPLAY_CONTEXT_CODE_POINTS,
                )
            ]
            candidates.append(
                LocationCandidate(
                    candidate_id=candidate_id,
                    locator=locator,
                    context_before=context_before,
                    exact=before,
                    context_after=context_after,
                    binding_digest=_location_binding_digest(
                        source_version,
                        candidate_id,
                        locator,
                        context_before,
                        context_after,
                    ),
                )
            )
    return tuple(candidates)


def _exact_occurrences(text: str, exact: str) -> Iterator[int]:
    """Yield overlapping exact matches without materializing all offsets."""
    start = 0
    while True:
        index = text.find(exact, start)
        if index < 0:
            return
        yield index
        start = index + 1


def _location_binding_digest(
    source_version: str,
    candidate_id: str,
    locator: ParagraphLocator,
    context_before: str,
    context_after: str,
) -> str:
    payload = {
        "source_version": source_version,
        "candidate_id": candidate_id,
        "locator": _locator_payload(locator),
        "context_before": context_before,
        "context_after": context_after,
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def parse_fixes(records: Iterable[Mapping[str, object]]) -> tuple[SafeFix, ...]:
    """Parse safe-fix records and reject duplicate IDs."""
    fixes: list[SafeFix] = []
    for record in records:
        actual = len(fixes) + 1
        if actual > MAX_FIXES:
            raise LimitExceededError(
                "fixes",
                MAX_FIXES,
                actual,
                "fixes",
            )
        fixes.append(SafeFix.from_mapping(record))
    parsed = tuple(fixes)
    _index_fixes(parsed)
    return parsed


def transition_fix(
    fix: SafeFix,
    target_status: str,
    state_machine: SafeFixStateMachine,
) -> SafeFix:
    """Return a copy of a fix after one allowed state transition."""
    return replace(
        fix,
        status=state_machine.transition(fix.status, target_status),
    )


def _prepare_fix_for_preview(fix: SafeFix) -> SafeFix:
    """Return the eligibility that the runtime can actually establish."""
    if fix.safety_class in _DETERMINISTIC_SAFETY_CLASSES:
        if fix.eligibility != "SAFE":
            raise ValidationError(
                f"{fix.id} deterministic fix must have SAFE eligibility"
            )
        return fix

    if fix.safety_class in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES:
        if fix.eligibility not in {"SAFE", "NEEDS_DECISION"}:
            raise ValidationError(
                f"{fix.id} semantic fix must have NEEDS_DECISION eligibility"
            )
        return replace(fix, eligibility="NEEDS_DECISION")

    raise ValidationError(f"{fix.id} has unsupported safety_class")


def preview_fixes(
    source: SourceMaterial,
    fixes: Sequence[SafeFix],
    findings: Mapping[str, object],
    state_machine: SafeFixStateMachine,
    requested_fix_ids: Sequence[str] | None = None,
    *,
    protected_spans: Sequence[ProtectedSpan] | None = None,
) -> tuple[ResolvedFix, ...]:
    """Resolve fixes and return integrity-checked PREVIEWED receipts."""
    source_material = _validate_source_material(source)
    source_text = source_material.text
    canonical_text = _canonicalize_source_text(source_text)
    _require_explicit_protected_spans(source_text, protected_spans)
    _enforce_collection_limit(
        findings,
        "findings",
        MAX_FINDINGS,
        "findings",
    )
    selected = _select_fixes(fixes, requested_fix_ids)
    resolved: list[ResolvedFix] = []
    canonical_material = replace(source_material, text=canonical_text)
    current_version = calculate_source_version(canonical_material)
    source_contract_digest = _source_contract_digest(canonical_material)
    protected = _validate_protected_spans(
        canonical_text,
        protected_spans,
    )
    manifest_digest = _protected_manifest_digest(protected)

    for submitted_fix in selected:
        fix = _prepare_fix_for_preview(submitted_fix)
        state_machine.transition(fix.status, "PREVIEWED")
        if _finding_resolution(fix.finding_id, findings) != "OPEN":
            raise ValidationError(f"{fix.finding_id} is not open")
        if fix.source_version != current_version:
            raise StaleFixError(f"{fix.id} source_version does not match")
        _validate_locate_binding(canonical_material, fix)
        resolved_fix = _resolve_fix(canonical_text, fix)
        protected_kind = _invalid_protected_change(
            canonical_text,
            resolved_fix,
            protected,
        )
        if protected_kind is not None:
            raise ProtectedFragmentError(
                f"{fix.id} would alter protected {protected_kind}"
            )
        resolved_claim = _validate_content_change(
            canonical_text,
            resolved_fix,
            findings[fix.finding_id],
        )
        previewed_fix = transition_fix(fix, "PREVIEWED", state_machine)
        receipt = replace(
            resolved_fix,
            fix=previewed_fix,
            protected_manifest_digest=manifest_digest,
            claim_span=resolved_claim,
            source_contract_digest=source_contract_digest,
        )
        resolved.append(
            replace(
                receipt,
                payload_digest=_receipt_payload_digest(receipt),
            )
        )

    conflicts = _overlapping_fix_ids(resolved)
    if conflicts:
        joined = ", ".join(sorted(conflicts))
        raise FixConflictError(f"Overlapping fixes: {joined}")

    return tuple(resolved)


def approve_fixes(
    previews: Sequence[ResolvedFix],
    state_machine: SafeFixStateMachine,
    confirmed_fix_ids: Sequence[str] | None = None,
    *,
    semantic_confirmed_fix_ids: Sequence[str] | None = None,
) -> tuple[ResolvedFix, ...]:
    """Approve immutable previews with separate semantic confirmation."""
    _enforce_collection_limit(
        previews,
        "receipts",
        MAX_RECEIPTS,
        "receipts",
    )
    if confirmed_fix_ids is None:
        raise ValidationError(
            "approve_fixes requires explicit user-confirmed FIX IDs"
        )
    if not confirmed_fix_ids:
        raise ValidationError("confirmed_fix_ids must not be empty")
    _enforce_collection_limit(
        confirmed_fix_ids,
        "confirmed_fix_ids",
        MAX_RECEIPTS,
        "fix_ids",
    )
    if len(confirmed_fix_ids) != len(set(confirmed_fix_ids)):
        raise ValidationError("confirmed_fix_ids must not contain duplicates")

    selected = _select_receipts(previews, confirmed_fix_ids)
    for preview in selected:
        if not isinstance(preview, ResolvedFix):
            raise ValidationError("approve_fixes requires preview receipts")
        if preview.fix.status != "PREVIEWED":
            raise InvalidTransitionError(
                f"{preview.fix.id} must be PREVIEWED before approval"
            )
        _validate_receipt_integrity(preview)

    semantic_ids = _semantic_confirmation_ids(
        semantic_confirmed_fix_ids,
        selected,
    )
    approved: list[ResolvedFix] = []
    for preview in selected:
        approval = replace(
            preview,
            fix=transition_fix(preview.fix, "APPROVED", state_machine),
            payload_digest="",
            semantic_confirmed=preview.fix.id in semantic_ids,
        )
        approved.append(
            replace(
                approval,
                payload_digest=_receipt_payload_digest(approval),
            )
        )
    return tuple(approved)


def _semantic_confirmation_ids(
    values: Sequence[str] | None,
    selected: Sequence[ResolvedFix],
) -> frozenset[str]:
    if values is None:
        provided: tuple[str, ...] = ()
    else:
        if isinstance(values, str):
            raise ValidationError(
                "semantic_confirmed_fix_ids must be a sequence of FIX IDs"
            )
        _enforce_collection_limit(
            values,
            "semantic_confirmed_fix_ids",
            MAX_RECEIPTS,
            "fix_ids",
        )
        provided = tuple(values)
        if any(not isinstance(value, str) for value in provided):
            raise ValidationError(
                "semantic_confirmed_fix_ids must be a sequence of FIX IDs"
            )
    if len(provided) != len(set(provided)):
        raise ValidationError(
            "semantic_confirmed_fix_ids must not contain duplicates"
        )

    selected_by_id = {receipt.fix.id: receipt for receipt in selected}
    unknown = set(provided) - set(selected_by_id)
    if unknown:
        joined = ", ".join(sorted(unknown))
        raise ValidationError(
            "semantic confirmation must target selected FIX IDs: "
            f"{joined}"
        )
    non_semantic = {
        fix_id
        for fix_id in provided
        if selected_by_id[fix_id].fix.safety_class
        not in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES
    }
    if non_semantic:
        joined = ", ".join(sorted(non_semantic))
        raise ValidationError(
            f"semantic confirmation is not applicable to: {joined}"
        )

    required = {
        receipt.fix.id
        for receipt in selected
        if receipt.fix.safety_class
        in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES
    }
    missing = required - set(provided)
    if missing:
        joined = ", ".join(sorted(missing))
        raise ValidationError(
            "separate semantic confirmation is required for: "
            f"{joined}"
        )
    return frozenset(provided)


def apply_fixes(
    source: SourceMaterial,
    approvals: Sequence[ResolvedFix],
    findings: Mapping[str, object],
    state_machine: SafeFixStateMachine,
    requested_fix_ids: Sequence[str] | None = None,
    *,
    protected_spans: Sequence[ProtectedSpan] | None = None,
) -> ApplyResult:
    """Apply approved preview receipts in reverse source order."""
    source_material = _validate_source_material(source)
    source_text = source_material.text
    canonical_text = _canonicalize_source_text(source_text)
    _require_explicit_protected_spans(source_text, protected_spans)
    _enforce_collection_limit(
        findings,
        "findings",
        MAX_FINDINGS,
        "findings",
    )
    canonical_material = replace(source_material, text=canonical_text)
    selected = _select_receipts(approvals, requested_fix_ids)
    current_version = calculate_source_version(canonical_material)
    current_contract_digest = _source_contract_digest(canonical_material)

    for receipt in selected:
        if not isinstance(receipt, ResolvedFix):
            raise ValidationError("apply_fixes requires approved preview receipts")
        _validate_receipt_integrity(receipt)
        if receipt.source_contract_digest != current_contract_digest:
            raise SourceFormatError(
                f"{receipt.fix.id} source input basis changed after preview"
            )
        fix = receipt.fix
        if fix.finding_id not in findings:
            raise UnknownFindingError(
                f"{fix.id} references unknown finding {fix.finding_id}"
            )
        if fix.status != "APPROVED":
            state_machine.transition(fix.status, "APPLIED")
            raise InvalidTransitionError(
                f"{fix.id} must be APPROVED before application"
            )
        if (
            fix.safety_class in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES
            and not receipt.semantic_confirmed
        ):
            raise ValidationError(
                f"{fix.id} requires separate semantic confirmation"
            )

    current_receipts = [
        receipt
        for receipt in selected
        if receipt.fix.source_version == current_version
    ]
    if current_receipts:
        protected = _validate_protected_spans(
            canonical_text,
            protected_spans,
        )
        manifest_digest = _protected_manifest_digest(protected)
        for receipt in current_receipts:
            if receipt.protected_manifest_digest != manifest_digest:
                raise ProtectedFragmentError(
                    f"{receipt.fix.id} protected manifest changed after preview"
                )
    else:
        protected = ()

    terminal: dict[str, tuple[str, str]] = {}
    resolved: list[ResolvedFix] = []

    for receipt in selected:
        fix = receipt.fix
        is_semantic_confirmation = (
            fix.safety_class in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES
            and fix.eligibility == "NEEDS_DECISION"
            and receipt.semantic_confirmed
        )
        if fix.eligibility != "SAFE" and not is_semantic_confirmation:
            terminal[fix.id] = ("SKIPPED", "Fix is not eligible for safe application")
            continue
        if _finding_resolution(fix.finding_id, findings) != "OPEN":
            terminal[fix.id] = ("SKIPPED", "Referenced finding is not open")
            continue
        if fix.source_version != current_version:
            terminal[fix.id] = ("STALE", "Source version has changed")
            continue

        try:
            _validate_locate_binding(canonical_material, fix)
            resolved_fix = _resolve_fix(canonical_text, fix)
            if (
                resolved_fix.start != receipt.start
                or resolved_fix.end != receipt.end
            ):
                terminal[fix.id] = (
                    "STALE",
                    "Resolved span differs from the preview receipt",
                )
                continue
            if resolved_fix.display_context != receipt.display_context:
                terminal[fix.id] = (
                    "STALE",
                    "Display context differs from the preview receipt",
                )
                continue
            protected_kind = _invalid_protected_change(
                canonical_text,
                resolved_fix,
                protected,
            )
            if protected_kind is not None:
                terminal[fix.id] = (
                    "SKIPPED",
                    f"Fix would alter protected {protected_kind}",
                )
                continue
            resolved_claim = _validate_content_change(
                canonical_text,
                resolved_fix,
                findings[fix.finding_id],
            )
            if resolved_claim != receipt.claim_span:
                terminal[fix.id] = (
                    "STALE",
                    "Linked claim span differs from the preview receipt",
                )
                continue
            resolved.append(
                replace(
                    resolved_fix,
                    payload_digest=receipt.payload_digest,
                    protected_manifest_digest=receipt.protected_manifest_digest,
                    claim_span=receipt.claim_span,
                )
            )
        except StaleFixError as exc:
            terminal[fix.id] = ("STALE", str(exc))
        except FixConflictError as exc:
            terminal[fix.id] = ("CONFLICT", str(exc))
        except UnsafeContentChangeError as exc:
            terminal[fix.id] = ("SKIPPED", str(exc))

    conflicts = _overlapping_fix_ids(resolved)
    if conflicts:
        for fix_id in conflicts:
            terminal[fix_id] = ("CONFLICT", "Fix overlaps another selected fix")

    applicable = [item for item in resolved if item.fix.id not in terminal]
    projected_length = len(canonical_text) + sum(
        len(item.fix.after) - (item.end - item.start)
        for item in applicable
    )
    if projected_length > MAX_RESULT_CODE_POINTS:
        raise LimitExceededError(
            "apply.result",
            MAX_RESULT_CODE_POINTS,
            projected_length,
            "code_points",
        )
    updated_text = canonical_text
    for item in sorted(applicable, key=lambda candidate: candidate.start, reverse=True):
        updated_text = (
            updated_text[: item.start]
            + item.fix.after
            + updated_text[item.end :]
        )
        terminal[item.fix.id] = ("APPLIED", "Fix applied")

    spans = {item.fix.id: (item.start, item.end) for item in resolved}
    outcomes: list[FixOutcome] = []
    for receipt in selected:
        fix = receipt.fix
        target_status, message = terminal[fix.id]
        start, end = spans.get(fix.id, (None, None))
        outcomes.append(
            FixOutcome(
                fix=transition_fix(fix, target_status, state_machine),
                start=start,
                end=end,
                message=message,
            )
        )

    return ApplyResult(
        text=updated_text,
        source_version=calculate_source_version(
            replace(source_material, text=updated_text)
        ),
        outcomes=tuple(outcomes),
    )


def _require_string(data: Mapping[str, object], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValidationError(f"{key} must be a string")
    return value


def _string_set(value: object, name: str) -> frozenset[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValidationError(f"{name} must be an array of strings")
    if len(value) != len(set(value)):
        raise ValidationError(f"{name} must not contain duplicates")
    return frozenset(value)


def _parse_transitions(value: object) -> dict[str, frozenset[str]]:
    if not isinstance(value, Mapping):
        raise ValidationError("transitions must be an object")

    transitions: dict[str, frozenset[str]] = {}
    for source, targets in value.items():
        if not isinstance(source, str):
            raise ValidationError("transition source must be a string")
        transitions[source] = _string_set(targets, f"transitions.{source}")
    return transitions


def _canonicalize_source_text(source_text: str) -> str:
    if not isinstance(source_text, str):
        raise SourceFormatError("Source text must be a string")
    canonical_text = source_text.replace("\r\n", "\n").replace("\r", "\n")
    _enforce_text_limit(
        canonical_text,
        "source.text",
        MAX_SOURCE_CODE_POINTS,
    )
    return canonical_text


def _validate_source_material(source: object) -> SourceMaterial:
    if not isinstance(source, SourceMaterial):
        raise SourceFormatError("source must be an explicit SourceMaterial")
    if not isinstance(source.text, str):
        raise SourceFormatError("SourceMaterial.text must be a string")
    expected: dict[str, tuple[str, tuple[str, ...]]] = {
        "TEXT": ("USER_TEXT", ()),
        "DOCX": ("EXTRACTED_TEXT", ()),
        "URL": (
            "EXTRACTED_AUTHOR_TEXT",
            (
                "NAVIGATION",
                "FOOTER",
                "RECOMMENDATIONS",
                "GLOBAL_PROMO_BLOCKS",
            ),
        ),
    }
    try:
        extraction_basis, excluded_regions = expected[source.input_type]
    except KeyError as exc:
        raise SourceFormatError(
            f"Unsupported input type: {source.input_type!r}"
        ) from exc
    if source.extraction_basis != extraction_basis:
        raise SourceFormatError(
            f"{source.input_type} requires extraction basis "
            f"{extraction_basis}"
        )
    if source.excluded_regions != excluded_regions:
        raise SourceFormatError(
            f"{source.input_type} excluded regions do not match the contract"
        )
    return source


def _source_contract_digest(source: SourceMaterial) -> str:
    payload = {
        "input_type": source.input_type,
        "extraction_basis": source.extraction_basis,
        "excluded_regions": source.excluded_regions,
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def paragraph_spans(source_text: str) -> tuple[tuple[int, int], ...]:
    """Return paragraphs separated only by empty LF-delimited lines."""
    if not isinstance(source_text, str):
        raise SourceFormatError("Source text must be a string")
    _enforce_text_limit(
        source_text,
        "source.text",
        MAX_SOURCE_CODE_POINTS,
    )
    spans: list[tuple[int, int]] = []
    paragraph_start: int | None = None
    offset = 0

    lines = source_text.split("\n")
    for index, content in enumerate(lines):
        if content == "":
            if paragraph_start is not None:
                paragraph_end = offset
                if source_text[paragraph_end - 1 : paragraph_end] == "\n":
                    paragraph_end -= 1
                if len(spans) >= MAX_PARAGRAPHS:
                    raise LimitExceededError(
                        "source.paragraphs",
                        MAX_PARAGRAPHS,
                        len(spans) + 1,
                        "paragraphs",
                    )
                spans.append((paragraph_start, paragraph_end))
                paragraph_start = None
        elif paragraph_start is None:
            paragraph_start = offset
        offset += len(content)
        if index < len(lines) - 1:
            offset += 1

    if paragraph_start is not None:
        paragraph_end = len(source_text)
        if source_text[paragraph_end - 1 : paragraph_end] == "\n":
            paragraph_end -= 1
        if len(spans) >= MAX_PARAGRAPHS:
            raise LimitExceededError(
                "source.paragraphs",
                MAX_PARAGRAPHS,
                len(spans) + 1,
                "paragraphs",
            )
        spans.append((paragraph_start, paragraph_end))

    return tuple(spans)


def _resolve_fix(source_text: str, fix: SafeFix) -> ResolvedFix:
    start, end = _resolve_locator_span(
        source_text,
        fix.locator,
        fix.id,
    )
    if source_text[start:end] != fix.before:
        raise StaleFixError(f"{fix.id} source fragment has changed")
    return ResolvedFix(
        fix=fix,
        start=start,
        end=end,
        display_context=_display_context_for_span(
            source_text,
            start,
            end,
            fix.locate_candidate_id,
        ),
    )


def _validate_locate_binding(
    source: SourceMaterial,
    fix: SafeFix,
) -> None:
    for candidate in locate_candidates(source, fix.before):
        if candidate.candidate_id != fix.locate_candidate_id:
            continue
        if (
            candidate.locator != fix.locator
            or candidate.binding_digest != fix.locate_binding_digest
        ):
            raise StaleFixError(
                f"{fix.id} locate candidate binding does not match"
            )
        return
    raise StaleFixError(
        f"{fix.id} must reuse a candidate produced by locate"
    )


def _display_context_for_span(
    source_text: str,
    start: int,
    end: int,
    candidate_id: str,
) -> DisplayContext:
    for paragraph_start, paragraph_end in paragraph_spans(source_text):
        if paragraph_start <= start and end <= paragraph_end:
            paragraph_text = source_text[paragraph_start:paragraph_end]
            relative_start = start - paragraph_start
            relative_end = end - paragraph_start
            context_start = max(
                0,
                relative_start - DISPLAY_CONTEXT_CODE_POINTS,
            )
            context_end = min(
                len(paragraph_text),
                relative_end + DISPLAY_CONTEXT_CODE_POINTS,
            )
            return DisplayContext(
                candidate_id=candidate_id,
                paragraph_lead=paragraph_text[:DISPLAY_CONTEXT_CODE_POINTS],
                context_before=paragraph_text[context_start:relative_start],
                exact=paragraph_text[relative_start:relative_end],
                context_after=paragraph_text[relative_end:context_end],
            )
    raise ValidationError("resolved fix must stay inside one paragraph")


def _resolve_locator_span(
    source_text: str,
    locator: ParagraphLocator,
    label: str,
) -> tuple[int, int]:
    paragraphs = paragraph_spans(source_text)
    if locator.paragraph > len(paragraphs):
        raise StaleFixError(
            f"{label} paragraph {locator.paragraph} does not exist"
        )

    paragraph_start, paragraph_end = paragraphs[locator.paragraph - 1]
    paragraph_text = source_text[paragraph_start:paragraph_end]
    occurrence = locator.occurrence
    relative_start: int | None = None
    match_count = 0
    for match_count, candidate_start in enumerate(
        _exact_occurrences(paragraph_text, locator.exact),
        start=1,
    ):
        if match_count > MAX_LOCATE_MATCHES:
            raise LimitExceededError(
                "locate.matches",
                MAX_LOCATE_MATCHES,
                match_count,
                "matches",
            )
        if occurrence is None:
            if match_count > 1:
                raise FixConflictError(
                    f"{label} locator is ambiguous: at least 2 matches"
                )
            relative_start = candidate_start
        elif match_count == occurrence:
            relative_start = candidate_start
            break

    if match_count == 0:
        raise StaleFixError(f"{label} exact source fragment was not found")
    if occurrence is None:
        assert relative_start is not None
    elif relative_start is None:
        raise StaleFixError(
            f"{label} occurrence {occurrence} does not exist"
        )

    start = paragraph_start + relative_start
    end = start + len(locator.exact)
    return start, end


def _index_fixes(fixes: Sequence[SafeFix]) -> dict[str, SafeFix]:
    _enforce_collection_limit(
        fixes,
        "fixes",
        MAX_FIXES,
        "fixes",
    )
    indexed: dict[str, SafeFix] = {}
    for fix in fixes:
        if fix.id in indexed:
            raise ValidationError(f"Duplicate fix ID: {fix.id}")
        indexed[fix.id] = fix
    return indexed


def _select_fixes(
    fixes: Sequence[SafeFix],
    requested_fix_ids: Sequence[str] | None,
) -> tuple[SafeFix, ...]:
    indexed = _index_fixes(fixes)
    if requested_fix_ids is None:
        return tuple(fixes)
    _enforce_collection_limit(
        requested_fix_ids,
        "requested_fix_ids",
        MAX_FIXES,
        "fix_ids",
    )
    if len(requested_fix_ids) != len(set(requested_fix_ids)):
        raise ValidationError("Requested fix IDs must not contain duplicates")

    selected: list[SafeFix] = []
    for fix_id in requested_fix_ids:
        try:
            selected.append(indexed[fix_id])
        except KeyError as exc:
            raise UnknownFixError(f"Unknown fix ID: {fix_id}") from exc
    return tuple(selected)


def _select_receipts(
    receipts: Sequence[ResolvedFix],
    requested_fix_ids: Sequence[str] | None,
) -> tuple[ResolvedFix, ...]:
    _enforce_collection_limit(
        receipts,
        "receipts",
        MAX_RECEIPTS,
        "receipts",
    )
    indexed: dict[str, ResolvedFix] = {}
    for receipt in receipts:
        if not isinstance(receipt, ResolvedFix):
            raise ValidationError("safe-fix application requires preview receipts")
        fix_id = receipt.fix.id
        if fix_id in indexed:
            raise ValidationError(f"Duplicate fix ID: {fix_id}")
        indexed[fix_id] = receipt
    if requested_fix_ids is None:
        return tuple(receipts)
    _enforce_collection_limit(
        requested_fix_ids,
        "requested_fix_ids",
        MAX_RECEIPTS,
        "fix_ids",
    )
    if len(requested_fix_ids) != len(set(requested_fix_ids)):
        raise ValidationError("Requested fix IDs must not contain duplicates")

    selected: list[ResolvedFix] = []
    for fix_id in requested_fix_ids:
        try:
            selected.append(indexed[fix_id])
        except KeyError as exc:
            raise UnknownFixError(f"Unknown fix ID: {fix_id}") from exc
    return tuple(selected)


def _locator_payload(locator: ParagraphLocator | None) -> object:
    if locator is None:
        return None
    return {
        "paragraph": locator.paragraph,
        "exact": locator.exact,
        "occurrence": locator.occurrence,
    }


def _fix_payload_digest(fix: SafeFix) -> str:
    payload = {
        "id": fix.id,
        "finding_id": fix.finding_id,
        "source_version": fix.source_version,
        "locator": _locator_payload(fix.locator),
        "before": fix.before,
        "after": fix.after,
        "safety_class": fix.safety_class,
        "eligibility": fix.eligibility,
        "status": fix.status,
        "locate_candidate_id": fix.locate_candidate_id,
        "locate_binding_digest": fix.locate_binding_digest,
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _receipt_payload_digest(receipt: ResolvedFix) -> str:
    claim_span = receipt.claim_span
    display_context = receipt.display_context
    payload = {
        "card_digest": _fix_payload_digest(receipt.fix),
        "start": receipt.start,
        "end": receipt.end,
        "source_contract_digest": receipt.source_contract_digest,
        "protected_manifest_digest": receipt.protected_manifest_digest,
        "semantic_confirmed": receipt.semantic_confirmed,
        "claim_span": (
            None
            if claim_span is None
            else {
                "scope": claim_span.scope,
                "start": claim_span.start,
                "end": claim_span.end,
                "text_digest": claim_span.text_digest,
            }
        ),
        "display_context": (
            None
            if display_context is None
            else {
                "candidate_id": display_context.candidate_id,
                "paragraph_lead": display_context.paragraph_lead,
                "context_before": display_context.context_before,
                "exact": display_context.exact,
                "context_after": display_context.context_after,
            }
        ),
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _protected_manifest_digest(
    protected_spans: Sequence[ProtectedSpan],
) -> str:
    payload = sorted(
        {
            (span.start, span.end, span.kind)
            for span in protected_spans
        }
    )
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _validate_receipt_integrity(receipt: ResolvedFix) -> None:
    if receipt.start < 0 or receipt.end <= receipt.start:
        raise ValidationError(f"{receipt.fix.id} preview span is invalid")
    context = receipt.display_context
    if not isinstance(context, DisplayContext):
        raise ValidationError(
            f"{receipt.fix.id} preview display context is missing"
        )
    if context.exact != receipt.fix.before:
        raise ValidationError(
            f"{receipt.fix.id} preview display context changed"
        )
    if context.candidate_id != receipt.fix.locate_candidate_id:
        raise ValidationError(
            f"{receipt.fix.id} preview locate candidate changed"
        )
    if not _SOURCE_VERSION_RE.fullmatch(
        receipt.fix.locate_binding_digest
    ):
        raise ValidationError(
            f"{receipt.fix.id} locate binding receipt is invalid"
        )
    if any(
        "\r" in value
        for value in (
            context.candidate_id,
            context.paragraph_lead,
            context.context_before,
            context.exact,
            context.context_after,
        )
    ):
        raise ValidationError(
            f"{receipt.fix.id} preview display context must use LF"
        )
    if (
        len(context.paragraph_lead) > DISPLAY_CONTEXT_CODE_POINTS
        or len(context.context_before) > DISPLAY_CONTEXT_CODE_POINTS
        or len(context.context_after) > DISPLAY_CONTEXT_CODE_POINTS
    ):
        raise ValidationError(
            f"{receipt.fix.id} preview display context is too long"
        )
    if receipt.payload_digest != _receipt_payload_digest(
        replace(receipt, payload_digest="")
    ):
        raise ValidationError(
            f"{receipt.fix.id} payload changed after preview"
        )
    if not _SOURCE_VERSION_RE.fullmatch(receipt.protected_manifest_digest):
        raise ValidationError(
            f"{receipt.fix.id} protected manifest receipt is invalid"
        )
    if not _SOURCE_VERSION_RE.fullmatch(receipt.source_contract_digest):
        raise ValidationError(
            f"{receipt.fix.id} source contract receipt is invalid"
        )
    is_semantic = (
        receipt.fix.safety_class in _SEMANTIC_CONFIRMATION_SAFETY_CLASSES
    )
    if is_semantic and receipt.fix.eligibility != "NEEDS_DECISION":
        raise ValidationError(
            f"{receipt.fix.id} semantic receipt must remain NEEDS_DECISION"
        )
    if (
        receipt.fix.safety_class in _DETERMINISTIC_SAFETY_CLASSES
        and receipt.fix.eligibility != "SAFE"
    ):
        raise ValidationError(
            f"{receipt.fix.id} deterministic receipt must remain SAFE"
        )
    if not isinstance(receipt.semantic_confirmed, bool):
        raise ValidationError(
            f"{receipt.fix.id} semantic confirmation receipt is invalid"
        )
    if receipt.semantic_confirmed and not is_semantic:
        raise ValidationError(
            f"{receipt.fix.id} cannot carry semantic confirmation"
        )
    if (
        receipt.fix.status == "PREVIEWED"
        and receipt.semantic_confirmed
    ):
        raise ValidationError(
            f"{receipt.fix.id} cannot be semantically confirmed before approval"
        )
    if (
        receipt.fix.status == "APPROVED"
        and is_semantic
        and not receipt.semantic_confirmed
    ):
        raise ValidationError(
            f"{receipt.fix.id} requires separate semantic confirmation"
        )


def _finding_resolution(
    finding_id: str,
    findings: Mapping[str, object],
) -> str:
    try:
        finding = findings[finding_id]
    except KeyError as exc:
        raise UnknownFindingError(f"Unknown finding ID: {finding_id}") from exc

    if isinstance(finding, str):
        return finding
    if isinstance(finding, Mapping):
        resolution = finding.get("resolution")
        if isinstance(resolution, str):
            return resolution
    raise ValidationError(f"Finding {finding_id} has no string resolution")


def _overlapping_fix_ids(resolved: Sequence[ResolvedFix]) -> frozenset[str]:
    conflicts: set[str] = set()
    ordered = sorted(resolved, key=lambda item: (item.start, item.end))
    for index, left in enumerate(ordered):
        for right in ordered[index + 1 :]:
            if right.start >= left.end:
                break
            if left.start < right.end and right.start < left.end:
                conflicts.add(left.fix.id)
                conflicts.add(right.fix.id)
    return frozenset(conflicts)


def _validate_protected_spans(
    source_text: str,
    protected_spans: Sequence[ProtectedSpan] | None,
) -> tuple[ProtectedSpan, ...]:
    if protected_spans is None:
        raise ValidationError(
            "protected_spans must be supplied after scanning protected content"
        )
    _enforce_collection_limit(
        protected_spans,
        "protected_spans",
        MAX_PROTECTED_SPANS,
        "spans",
    )
    unique: dict[tuple[int, int, str], ProtectedSpan] = {}

    def add_span(span: ProtectedSpan) -> None:
        key = (span.start, span.end, span.kind)
        if key in unique:
            return
        actual = len(unique) + 1
        if actual > MAX_PROTECTED_SPANS:
            raise LimitExceededError(
                "protected_spans.total",
                MAX_PROTECTED_SPANS,
                actual,
                "spans",
            )
        unique[key] = span

    for span in protected_spans:
        if not isinstance(span, ProtectedSpan):
            raise ValidationError(
                "protected_spans must contain ProtectedSpan records"
            )
        if (
            isinstance(span.start, bool)
            or isinstance(span.end, bool)
            or not isinstance(span.start, int)
            or not isinstance(span.end, int)
        ):
            raise ValidationError("protected span bounds must be integers")
        if span.start < 0 or span.end <= span.start or span.end > len(source_text):
            raise ValidationError("protected span is outside the source text")
        if not isinstance(span.kind, str) or not span.kind.strip():
            raise ValidationError("protected span kind must be non-empty")
        add_span(span)
    for start, end, _ in _extract_urls(source_text):
        add_span(ProtectedSpan(start, end, "URL"))
    for pattern, kind in (
        (_DIRECT_QUOTE_RE, "DIRECT_QUOTE"),
        (_MULTIWORD_ENTITY_RE, "POTENTIAL_ENTITY"),
        (_ALL_CAPS_ENTITY_RE, "POTENTIAL_ENTITY"),
        (_LATIN_TITLECASE_ENTITY_RE, "POTENTIAL_ENTITY"),
        (_CAMELCASE_ENTITY_RE, "POTENTIAL_ENTITY"),
        (_CODE_SPAN_RE, "CODE_OR_IDENTIFIER"),
    ):
        for match in pattern.finditer(source_text):
            add_span(ProtectedSpan(match.start(), match.end(), kind))
    return tuple(
        unique[key]
        for key in sorted(unique)
    )


def _require_explicit_protected_spans(
    source_text: str,
    protected_spans: Sequence[ProtectedSpan] | None,
) -> None:
    if not isinstance(source_text, str):
        raise SourceFormatError("Source text must be a string")
    if protected_spans is None:
        raise ValidationError(
            "protected_spans must be supplied after scanning protected content"
        )
    _enforce_collection_limit(
        protected_spans,
        "protected_spans",
        MAX_PROTECTED_SPANS,
        "spans",
    )
    if "\r" in source_text and protected_spans:
        raise SourceFormatError(
            "protected span offsets must target the canonical LF source"
        )


def _invalid_protected_change(
    source_text: str,
    resolved: ResolvedFix,
    protected_spans: Sequence[ProtectedSpan],
) -> str | None:
    overlapping = sorted(
        (
            protected
            for protected in protected_spans
            if resolved.start < protected.end
            and protected.start < resolved.end
        ),
        key=lambda span: (span.start, -span.end),
    )
    if not overlapping:
        return None

    for protected in overlapping:
        exact = source_text[protected.start : protected.end]
        if protected.kind == "CONFIRMED_QUANTITY":
            protected_values = tuple(
                atom.normalized for atom in _quantity_atoms(exact)
            )
            after_values = tuple(
                atom.normalized for atom in _quantity_atoms(resolved.fix.after)
            )
            if (
                not protected_values
                or not _is_subsequence(protected_values, after_values)
            ):
                return protected.kind
            continue
        before_occurrences = _protected_occurrence_starts(
            resolved.fix.before,
            exact,
            protected.kind,
        )
        after_occurrences = _protected_occurrence_starts(
            resolved.fix.after,
            exact,
            protected.kind,
        )
        if len(after_occurrences) != len(before_occurrences):
            return protected.kind

    outermost: list[ProtectedSpan] = []
    for protected in overlapping:
        if (
            protected.start < resolved.start
            or protected.end > resolved.end
        ):
            return protected.kind
        if (
            outermost
            and protected.start >= outermost[-1].start
            and protected.end <= outermost[-1].end
        ):
            continue
        if outermost and protected.start < outermost[-1].end:
            return protected.kind
        outermost.append(protected)

    cursor = 0
    for protected in outermost:
        exact = source_text[protected.start : protected.end]
        if protected.kind == "CONFIRMED_QUANTITY":
            continue
        matches = tuple(
            start
            for start in _protected_occurrence_starts(
                resolved.fix.after,
                exact,
                protected.kind,
            )
            if start >= cursor
        )
        if not matches:
            return protected.kind
        cursor = matches[0] + len(exact)
    return None


def _protected_occurrence_starts(
    text: str,
    exact: str,
    kind: str,
) -> tuple[int, ...]:
    if kind == "URL":
        return tuple(
            start
            for start, _, value in _extract_urls(text)
            if value == exact
        )
    left_boundary = r"(?<![\w])" if exact[:1].isalnum() else ""
    right_boundary = r"(?![\w])" if exact[-1:].isalnum() else ""
    pattern = re.compile(
        f"{left_boundary}{re.escape(exact)}{right_boundary}"
    )
    return tuple(match.start() for match in pattern.finditer(text))


def _extract_urls(text: str) -> Iterator[tuple[int, int, str]]:
    for match in _URL_CANDIDATE_RE.finditer(text):
        value = match.group(0)
        while value and value[-1] in _URL_TRAILING_PUNCTUATION:
            value = value[:-1]
        while (
            value.endswith(")")
            and value.count(")") > value.count("(")
        ):
            value = value[:-1]
        if value:
            yield match.start(), match.start() + len(value), value


def _validate_content_change(
    source_text: str,
    resolved: ResolvedFix,
    finding: object,
) -> ResolvedClaimSpan | None:
    fix = resolved.fix
    if (
        fix.before.count("\n") != fix.after.count("\n")
        or _newline_run_signature(fix.before)
        != _newline_run_signature(fix.after)
        or _line_token_membership_changed(fix.before, fix.after)
    ):
        raise UnsafeContentChangeError(
            f"{fix.id} changes paragraph or line boundaries"
        )

    _validate_safety_class_change(source_text, fix, finding)

    resolved_claim = None
    if fix.safety_class in _REMOVAL_SAFETY_CLASSES:
        resolved_claim = _validate_claim_removal(
            source_text,
            resolved,
            finding,
        )

    before_quantities = _quantity_atoms(fix.before)
    after_quantities = _quantity_atoms(fix.after)
    quantity_claim = _validate_atom_change(
        source_text,
        resolved,
        finding,
        before_quantities,
        after_quantities,
        "quantitative value",
    )

    before_temporal = _temporal_atoms(fix.before)
    after_temporal = _temporal_atoms(fix.after)
    temporal_claim = _validate_atom_change(
        source_text,
        resolved,
        finding,
        before_temporal,
        after_temporal,
        "date or period",
    )
    if (
        quantity_claim is not None
        and temporal_claim is not None
        and quantity_claim != temporal_claim
    ):
        raise UnsafeContentChangeError(
            f"{fix.id} removes values from different claim spans"
        )
    for atom_claim in (quantity_claim, temporal_claim):
        if (
            resolved_claim is not None
            and atom_claim is not None
            and resolved_claim != atom_claim
        ):
            raise UnsafeContentChangeError(
                f"{fix.id} atom change does not match the linked claim span"
            )
        resolved_claim = resolved_claim or atom_claim

    if (
        fix.safety_class == "REMOVE_UNSUPPORTED_CLAIM"
        and fix.after != ""
    ):
        raise UnsafeContentChangeError(
            f"{fix.id} must remove the complete unsupported claim"
        )

    before_urls = {value for _, _, value in _extract_urls(fix.before)}
    after_urls = {value for _, _, value in _extract_urls(fix.after)}
    new_urls = after_urls - before_urls
    source_urls = {value for _, _, value in _extract_urls(source_text)}
    unavailable_urls = {
        url for url in new_urls if url not in source_urls
    }
    if unavailable_urls:
        values = ", ".join(sorted(unavailable_urls))
        raise UnsafeContentChangeError(
            f"{fix.id} introduces URLs absent from the source: {values}"
        )

    before_markers = {
        match.group(0).casefold()
        for match in _STRONG_CONTENT_MARKER_RE.finditer(fix.before)
    }
    new_markers = {
        match.group(0).casefold()
        for match in _STRONG_CONTENT_MARKER_RE.finditer(fix.after)
    } - before_markers
    if new_markers:
        values = ", ".join(sorted(new_markers))
        raise UnsafeContentChangeError(
            f"{fix.id} introduces a stronger factual marker: {values}"
        )

    source_protected_values = _automatic_protected_values(source_text)
    introduced_values = (
        _automatic_protected_values(fix.after)
        - _automatic_protected_values(fix.before)
        - source_protected_values
    )
    if introduced_values:
        values = ", ".join(sorted(introduced_values))
        raise UnsafeContentChangeError(
            f"{fix.id} introduces an entity or protected token absent "
            f"from the source: {values}"
        )
    return resolved_claim


def _newline_run_signature(text: str) -> tuple[int, ...]:
    return tuple(len(match.group(0)) for match in re.finditer(r"\n+", text))


def _line_token_membership_changed(before: str, after: str) -> bool:
    """Return whether an unchanged token crossed a newline boundary."""
    before_lines = before.split("\n")
    after_lines = after.split("\n")
    if len(before_lines) != len(after_lines):
        return True

    before_membership = _token_line_membership(before_lines)
    after_membership = _token_line_membership(after_lines)
    for token, original_lines in before_membership.items():
        revised_lines = after_membership.get(token)
        if revised_lines is None:
            continue
        if any(
            original != revised
            for original, revised in zip(original_lines, revised_lines)
        ):
            return True
    return False


def _token_line_membership(lines: Sequence[str]) -> dict[str, list[int]]:
    membership: dict[str, list[int]] = {}
    for line_number, line in enumerate(lines):
        for token in _lexical_tokens(line):
            membership.setdefault(token, []).append(line_number)
    return membership


def _validate_safety_class_change(
    source_text: str,
    fix: SafeFix,
    finding: object,
) -> None:
    support = _finding_claim_support(finding)
    if fix.safety_class == "WEAKEN_TO_SUPPORTED":
        if support != "PARTIALLY_SUPPORTED_IN_PACKAGE":
            raise UnsafeContentChangeError(
                f"{fix.id} can weaken only a partially supported claim"
            )
        supported_replacement = _finding_supported_replacement(finding)
        if supported_replacement != fix.after:
            raise UnsafeContentChangeError(
                f"{fix.id} replacement is not the exact supported wording "
                "declared by the linked finding"
            )
    elif fix.safety_class == "REMOVE_UNSUPPORTED_PART":
        if support not in {
            "PARTIALLY_SUPPORTED_IN_PACKAGE",
            "NOT_SUPPORTED_IN_PACKAGE",
        }:
            raise UnsafeContentChangeError(
                f"{fix.id} can remove only an unsupported claim part"
            )
    elif fix.safety_class == "REMOVE_UNSUPPORTED_CLAIM":
        if support != "NOT_SUPPORTED_IN_PACKAGE":
            raise UnsafeContentChangeError(
                f"{fix.id} can remove only a fully unsupported claim"
            )
    elif fix.safety_class == "TYPOGRAPHY_ONLY":
        _validate_typography_change(fix)
    elif fix.safety_class == "LANGUAGE_UNAMBIGUOUS":
        _validate_unambiguous_language_change(fix)

    if fix.safety_class == "ADD_EXISTING_ATTRIBUTION":
        _validate_existing_attribution(source_text, fix)


def _finding_claim_support(finding: object) -> str | None:
    if not isinstance(finding, Mapping):
        return None
    support = finding.get("claim_support", finding.get("support"))
    if isinstance(support, str):
        return support
    return None


def _finding_supported_replacement(finding: object) -> str | None:
    if not isinstance(finding, Mapping):
        return None
    value = finding.get("supported_replacement")
    if isinstance(value, str):
        return value
    return None


def _validate_typography_change(fix: SafeFix) -> None:
    normalized_before = _HORIZONTAL_WHITESPACE_RE.sub(" ", fix.before)
    normalized_after = _HORIZONTAL_WHITESPACE_RE.sub(" ", fix.after)
    if normalized_before != normalized_after:
        raise UnsafeContentChangeError(
            f"{fix.id} changes a horizontal-whitespace boundary or a "
            "non-whitespace character in a typography-only fix"
        )


def _validate_claim_removal(
    source_text: str,
    resolved: ResolvedFix,
    finding: object,
) -> ResolvedClaimSpan:
    fix = resolved.fix
    claim_span = _resolve_finding_claim_span(
        source_text,
        fix.finding_id,
        finding,
    )
    claim_text = source_text[claim_span.start:claim_span.end]
    if not _contains_claim_content(claim_text):
        raise UnsafeContentChangeError(
            f"{fix.id} linked claim span has no claim content"
        )
    if fix.safety_class == "REMOVE_UNSUPPORTED_CLAIM":
        if claim_span.scope != "CLAIM":
            raise UnsafeContentChangeError(
                f"{fix.id} requires a CLAIM boundary"
            )
        if (
            resolved.start != claim_span.start
            or resolved.end != claim_span.end
            or fix.after != ""
        ):
            raise UnsafeContentChangeError(
                f"{fix.id} must delete exactly the complete claim span"
            )
        if not _span_is_complete_paragraph(
            source_text,
            claim_span.start,
            claim_span.end,
        ):
            raise UnsafeContentChangeError(
                f"{fix.id} deterministic claim removal must delete a "
                "complete paragraph"
            )
        return claim_span

    if claim_span.scope != "SUBCLAIM":
        raise UnsafeContentChangeError(
            f"{fix.id} requires a SUBCLAIM boundary"
        )
    if (
        claim_span.start < resolved.start
        or claim_span.end > resolved.end
    ):
        raise UnsafeContentChangeError(
            f"{fix.id} must contain the complete linked subclaim span"
        )

    relative_start = claim_span.start - resolved.start
    relative_end = claim_span.end - resolved.start
    removed_text = fix.before[relative_start:relative_end]
    if not removed_text.strip():
        raise UnsafeContentChangeError(
            f"{fix.id} linked subclaim must contain claim content"
        )

    left = fix.before[:relative_start]
    right = fix.before[relative_end:]
    if fix.after not in _allowed_subclaim_remainders(left, right):
        raise UnsafeContentChangeError(
            f"{fix.id} changes more than the linked unsupported subclaim"
        )
    return claim_span


def _span_is_complete_paragraph(
    source_text: str,
    start: int,
    end: int,
) -> bool:
    return any(
        paragraph_start == start and paragraph_end == end
        for paragraph_start, paragraph_end in paragraph_spans(source_text)
    )


def _contains_claim_content(text: str) -> bool:
    return bool(
        _lexical_tokens(text)
        or _quantity_atoms(text)
        or _temporal_atoms(text)
    )


def _validate_unambiguous_language_change(fix: SafeFix) -> None:
    before_tokens = _lexical_tokens(_mask_factual_atoms(fix.before))
    after_tokens = _lexical_tokens(_mask_factual_atoms(fix.after))
    if len(before_tokens) != len(after_tokens):
        raise UnsafeContentChangeError(
            f"{fix.id} language fix adds or removes lexical content"
        )
    for before, after in zip(before_tokens, after_tokens):
        if before == after:
            continue
        if _is_negation_flip(before, after):
            raise UnsafeContentChangeError(
                f"{fix.id} language fix changes negation"
            )
        if _edit_distance(before, after, limit=2) <= 2:
            continue
        raise UnsafeContentChangeError(
            f"{fix.id} language fix changes meaning-bearing words"
        )


def _is_negation_flip(left: str, right: str) -> bool:
    return left == f"не{right}" or right == f"не{left}"


def _validate_existing_attribution(source_text: str, fix: SafeFix) -> None:
    before_tokens = _lexical_tokens(fix.before)
    after_tokens = _lexical_tokens(fix.after)
    added_runs = _added_token_runs(before_tokens, after_tokens)
    if added_runs is None or len(added_runs) != 1:
        raise UnsafeContentChangeError(
            f"{fix.id} attribution must only add one contiguous wording"
        )
    source_tokens = _lexical_tokens(source_text)
    if not _contains_contiguous_tokens(source_tokens, added_runs[0]):
        raise UnsafeContentChangeError(
            f"{fix.id} attribution wording is not a contiguous source fragment"
        )


def _added_token_runs(
    before_tokens: Sequence[str],
    after_tokens: Sequence[str],
) -> tuple[tuple[str, ...], ...] | None:
    before_index = 0
    current: list[str] = []
    runs: list[tuple[str, ...]] = []
    for token in after_tokens:
        if (
            before_index < len(before_tokens)
            and token == before_tokens[before_index]
        ):
            if current:
                runs.append(tuple(current))
                current = []
            before_index += 1
        else:
            current.append(token)
    if current:
        runs.append(tuple(current))
    if before_index != len(before_tokens) or not runs:
        return None
    return tuple(runs)


def _contains_contiguous_tokens(
    tokens: Sequence[str],
    candidate: Sequence[str],
) -> bool:
    width = len(candidate)
    return width > 0 and any(
        tuple(tokens[index : index + width]) == tuple(candidate)
        for index in range(len(tokens) - width + 1)
    )


def _mask_factual_atoms(text: str) -> str:
    spans = [
        (atom.start, atom.end)
        for atom in (*_quantity_atoms(text), *_temporal_atoms(text))
    ]
    if not spans:
        return text
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    masked = text
    for start, end in reversed(merged):
        masked = masked[:start] + " FACTUAL_ATOM " + masked[end:]
    return masked


def _lexical_tokens(text: str) -> tuple[str, ...]:
    return tuple(
        token.casefold()
        for token in re.findall(
            r"[A-Za-zА-Яа-яЁё0-9]+(?:[-‑][A-Za-zА-Яа-яЁё0-9]+)*",
            text,
        )
    )


def _edit_distance(left: str, right: str, *, limit: int) -> int:
    """Return exact distance through ``limit``, otherwise ``limit + 1``."""
    if left == right:
        return 0
    if abs(len(left) - len(right)) > limit:
        return limit + 1

    exceeded = limit + 1
    previous = {
        right_index: right_index
        for right_index in range(min(len(right), limit) + 1)
    }
    for left_index, left_char in enumerate(left, start=1):
        band_start = max(0, left_index - limit)
        band_end = min(len(right), left_index + limit)
        current: dict[int, int] = {}
        for right_index in range(band_start, band_end + 1):
            if right_index == 0:
                value = left_index
                if value <= limit:
                    current[right_index] = value
                continue

            value = min(
                current.get(right_index - 1, exceeded) + 1,
                previous.get(right_index, exceeded) + 1,
                previous.get(right_index - 1, exceeded)
                + (left_char != right[right_index - 1]),
            )
            if value <= limit:
                current[right_index] = value
        if not current:
            return exceeded
        previous = current
    return previous.get(len(right), exceeded)


def _automatic_protected_values(text: str) -> set[str]:
    values = {value for _, _, value in _extract_urls(text)}
    for pattern in (
        _DIRECT_QUOTE_RE,
        _MULTIWORD_ENTITY_RE,
        _ALL_CAPS_ENTITY_RE,
        _LATIN_TITLECASE_ENTITY_RE,
        _CAMELCASE_ENTITY_RE,
        _CODE_SPAN_RE,
    ):
        values.update(match.group(0) for match in pattern.finditer(text))
    return values


def _validate_atom_change(
    source_text: str,
    resolved: ResolvedFix,
    finding: object,
    before_atoms: Sequence[QuantityAtom | TemporalAtom],
    after_atoms: Sequence[QuantityAtom | TemporalAtom],
    atom_label: str,
) -> ResolvedClaimSpan | None:
    fix = resolved.fix
    before_values = tuple(atom.normalized for atom in before_atoms)
    after_values = tuple(atom.normalized for atom in after_atoms)
    if after_values == before_values:
        return None
    if not _is_subsequence(after_values, before_values):
        raise UnsafeContentChangeError(
            f"{fix.id} introduces, reorders or changes a {atom_label}"
        )

    claim_span = _resolve_finding_claim_span(
        source_text,
        fix.finding_id,
        finding,
    )
    removed_indices = {
        index
        for index, atom in enumerate(before_atoms)
        if resolved.start + atom.start >= claim_span.start
        and resolved.start + atom.end <= claim_span.end
    }
    if not removed_indices:
        raise UnsafeContentChangeError(
            f"{fix.id} removes a {atom_label} outside the linked claim"
        )
    expected_after = tuple(
        atom.normalized
        for index, atom in enumerate(before_atoms)
        if index not in removed_indices
    )
    if after_values != expected_after:
        raise UnsafeContentChangeError(
            f"{fix.id} must remove exactly the {atom_label}s inside "
            "the linked claim span"
        )

    if (
        resolved.start > claim_span.start
        or resolved.end < claim_span.end
    ):
        raise UnsafeContentChangeError(
            f"{fix.id} does not remove the complete linked claim span"
        )
    for index in sorted(removed_indices):
        atom = before_atoms[index]
        atom_start = resolved.start + atom.start
        atom_end = resolved.start + atom.end
        if atom_start < claim_span.start or atom_end > claim_span.end:
            raise UnsafeContentChangeError(
                f"{fix.id} removes a {atom_label} outside "
                "the linked unsupported claim"
            )

    if fix.safety_class == "REMOVE_UNSUPPORTED_CLAIM":
        if claim_span.scope != "CLAIM":
            raise UnsafeContentChangeError(
                f"{fix.id} requires a CLAIM boundary"
            )
        if (
            resolved.start != claim_span.start
            or resolved.end != claim_span.end
            or fix.after != ""
        ):
            raise UnsafeContentChangeError(
                f"{fix.id} must delete exactly the complete claim span"
            )
    elif fix.safety_class == "REMOVE_UNSUPPORTED_PART":
        if claim_span.scope != "SUBCLAIM":
            raise UnsafeContentChangeError(
                f"{fix.id} requires a SUBCLAIM boundary"
            )
        relative_start = claim_span.start - resolved.start
        relative_end = claim_span.end - resolved.start
        allowed_remainders = _allowed_subclaim_remainders(
            fix.before[:relative_start],
            fix.before[relative_end:],
        )
        if fix.after not in allowed_remainders:
            raise UnsafeContentChangeError(
                f"{fix.id} changes more than the linked unsupported subclaim"
            )
    else:
        raise UnsafeContentChangeError(
            f"{fix.id} removes a quantitative value without an allowed "
            "claim-removal safety class"
        )
    return claim_span


def _resolve_finding_claim_span(
    source_text: str,
    finding_id: str,
    finding: object,
) -> ResolvedClaimSpan:
    if not isinstance(finding, Mapping):
        raise UnsafeContentChangeError(
            f"{finding_id} must declare claim_span for claim removal"
        )
    record = finding.get("claim_span")
    if not isinstance(record, Mapping):
        raise UnsafeContentChangeError(
            f"{finding_id} must declare claim_span for claim removal"
        )
    unknown = set(record) - {"scope", "locator"}
    if unknown:
        joined = ", ".join(sorted(unknown))
        raise UnsafeContentChangeError(
            f"{finding_id}.claim_span has unknown fields: {joined}"
        )
    scope = record.get("scope")
    locator_value = record.get("locator")
    if scope not in {"CLAIM", "SUBCLAIM"}:
        raise UnsafeContentChangeError(
            f"{finding_id}.claim_span.scope must be CLAIM or SUBCLAIM"
        )
    if not isinstance(locator_value, Mapping):
        raise UnsafeContentChangeError(
            f"{finding_id}.claim_span.locator must be an object"
        )
    try:
        locator = ParagraphLocator.from_mapping(locator_value)
        start, end = _resolve_locator_span(
            source_text,
            locator,
            f"{finding_id}.claim_span",
        )
    except LimitExceededError:
        raise
    except (ValidationError, StaleFixError, FixConflictError) as exc:
        raise UnsafeContentChangeError(str(exc)) from exc
    exact = source_text[start:end]
    digest = f"sha256:{hashlib.sha256(exact.encode('utf-8')).hexdigest()}"
    return ResolvedClaimSpan(
        scope=scope,
        start=start,
        end=end,
        text_digest=digest,
    )


def _allowed_subclaim_remainders(
    left: str,
    right: str,
) -> frozenset[str]:
    """Return exact deletion plus local horizontal-space cleanup variants."""
    variants = {left + right}
    left_without_space = left.rstrip(" \t\u00a0\u202f")
    right_without_space = right.lstrip(" \t\u00a0\u202f")
    if left_without_space == left and right_without_space == right:
        return frozenset(variants)

    if not left_without_space or not right_without_space:
        separator = ""
    elif (
        right_without_space[0] in ".,!?;:%)]}»”’"
        or left_without_space[-1] in "([{\«“‘"
    ):
        separator = ""
    else:
        separator = " "
    variants.add(left_without_space + separator + right_without_space)
    return frozenset(variants)


def _quantity_atoms(text: str) -> tuple[QuantityAtom, ...]:
    atoms: list[QuantityAtom] = []
    for match in _QUANTITY_RE.finditer(text):
        sign_before = match.group("sign_before") or ""
        sign_after = match.group("sign_after") or ""
        if sign_before and sign_after:
            raise UnsafeContentChangeError(
                "A quantitative value contains more than one sign"
            )
        sign = sign_before or sign_after
        if sign in {"−", "–", "—"}:
            sign = "-"
        currency_prefix = _normalize_unit(match.group("currency_prefix"))
        currency_suffix = _normalize_unit(match.group("currency_suffix"))
        number = _normalize_number(match.group("number"))
        range_number = match.group("range_number")
        if range_number:
            number = f"{number}-{_normalize_number(range_number)}"
        unit = _normalize_unit(match.group("unit"))
        scale_by_unit = {
            "thousand": Decimal("1000"),
            "million": Decimal("1000000"),
            "billion": Decimal("1000000000"),
        }
        if unit in scale_by_unit:
            number = _scale_normalized_number(
                number,
                scale_by_unit[unit],
            )
            unit = ""
        if currency_prefix:
            unit = (
                currency_prefix
                if not unit
                else f"{currency_prefix}+{unit}"
            )
        if currency_suffix:
            unit = (
                currency_suffix
                if not unit
                else f"{unit}+{currency_suffix}"
            )
        raw_match = match.group(0)
        leading_whitespace = len(raw_match) - len(raw_match.lstrip())
        atoms.append(
            QuantityAtom(
                start=match.start() + leading_whitespace,
                end=match.end(),
                normalized=f"{sign}{number}|{unit}",
            )
        )
    return tuple(atoms)


def _temporal_atoms(text: str) -> tuple[TemporalAtom, ...]:
    atoms: list[TemporalAtom] = []
    for match in _NUMERIC_DATE_RE.finditer(text):
        year = match.group("year")
        atoms.append(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=(
                    f"date:{int(year):04d}-"
                    f"{int(match.group('month')):02d}-"
                    f"{int(match.group('day')):02d}"
                ),
            )
        )
    for match in _QUARTER_RE.finditer(text):
        value = match.group("value").casefold()
        if value.startswith("перв"):
            value = "1"
        elif value.startswith("втор"):
            value = "2"
        elif value.startswith("трет"):
            value = "3"
        elif value.startswith(("четвёрт", "четверт")):
            value = "4"
        atoms.append(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=f"quarter:{value.upper()}",
            )
        )
    for match in _HALF_YEAR_RE.finditer(text):
        value = match.group("value").casefold()
        if value.startswith("перв"):
            value = "1"
        elif value.startswith("втор"):
            value = "2"
        atoms.append(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=f"half-year:{value.upper()}",
            )
        )
    for match in _MONTH_RE.finditer(text):
        prefix = _normalize_temporal_prefix(match.group("prefix"))
        month = _MONTH_FORMS[match.group("month").casefold()]
        atoms.append(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=f"month:{prefix}:{month}",
            )
        )
    for match in _TEMPORAL_UNIT_RE.finditer(text):
        prefix = _normalize_temporal_prefix(match.group("prefix"))
        qualifier = (match.group("qualifier") or "").casefold()
        atoms.append(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=(
                    f"period:{prefix}:{qualifier}:"
                    f"{_normalize_temporal_unit(match.group('unit'))}"
                ),
            )
        )
    for pattern, prefix in (
        (_RELATIVE_DATE_RE, "relative"),
        (_FREQUENCY_RE, "frequency"),
    ):
        atoms.extend(
            TemporalAtom(
                start=match.start(),
                end=match.end(),
                normalized=f"{prefix}:{match.group(0).casefold()}",
            )
            for match in pattern.finditer(text)
        )
    return tuple(
        sorted(
            {
                (atom.start, atom.end, atom.normalized): atom
                for atom in atoms
            }.values(),
            key=lambda atom: (atom.start, atom.end, atom.normalized),
        )
    )


def _normalize_temporal_prefix(value: str | None) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", value.casefold()).strip()


def _normalize_temporal_unit(value: str) -> str:
    lowered = value.casefold()
    if lowered.startswith("секунд"):
        return "second"
    if lowered.startswith("минут"):
        return "minute"
    if lowered.startswith("час"):
        return "hour"
    if lowered.startswith("сутк"):
        return "day"
    if lowered in {"день", "дня", "дней"}:
        return "day"
    if lowered.startswith("недел"):
        return "week"
    if lowered.startswith("месяц"):
        return "month"
    if lowered.startswith("квартал"):
        return "quarter"
    if lowered.startswith("полугоди") or lowered == "полгода":
        return "half-year"
    return "year"


def _scale_normalized_number(number: str, scale: Decimal) -> str:
    values: list[str] = []
    for part in number.split("-"):
        try:
            scaled = Decimal(part) * scale
        except InvalidOperation as exc:
            raise UnsafeContentChangeError(
                f"Cannot normalize scaled quantity: {number}"
            ) from exc
        values.append(_decimal_text(scaled))
    return "-".join(values)


def _decimal_text(value: Decimal) -> str:
    normalized = value.normalize()
    if normalized == normalized.to_integral():
        return str(normalized.quantize(Decimal("1")))
    return format(normalized, "f")


def _normalize_number(value: str) -> str:
    lowered = value.casefold()
    if lowered in _VULGAR_FRACTION_VALUES:
        return _VULGAR_FRACTION_VALUES[lowered]
    if re.search(r"\d", lowered):
        decimal_text = re.sub(
            r"[ \u00a0\u202f]",
            "",
            lowered,
        ).replace(",", ".")
        try:
            return _decimal_text(Decimal(decimal_text))
        except InvalidOperation as exc:
            raise UnsafeContentChangeError(
                f"Cannot normalize numeric value: {value}"
            ) from exc

    current = 0
    total = 0
    for token in re.findall(r"[а-яё]+", lowered):
        if token in _NUMBER_WORD_VALUES:
            current += _NUMBER_WORD_VALUES[token]
            continue
        scale = _NUMBER_SCALE_VALUES.get(token)
        if scale is None:
            raise UnsafeContentChangeError(
                f"Unrecognized Russian number word: {token}"
            )
        total += max(current, 1) * scale
        current = 0
    return str(total + current)


def _normalize_unit(value: str | None) -> str:
    if value is None:
        return ""
    lowered = value.lower().rstrip(".")
    months = {
        "января": "month:01",
        "февраля": "month:02",
        "марта": "month:03",
        "апреля": "month:04",
        "мая": "month:05",
        "июня": "month:06",
        "июля": "month:07",
        "августа": "month:08",
        "сентября": "month:09",
        "октября": "month:10",
        "ноября": "month:11",
        "декабря": "month:12",
    }
    if lowered in months:
        return months[lowered]
    if lowered == "%" or lowered.startswith("процент"):
        return "%"
    if lowered.startswith(("тыс", "тысяч")):
        return "thousand"
    if lowered.startswith(("млн", "миллион")):
        return "million"
    if lowered.startswith(("млрд", "миллиард")):
        return "billion"
    if lowered in {"мс", "ms"}:
        return "millisecond"
    if lowered == "с":
        return "second"
    if lowered.startswith(("сек", "секунд")):
        return "second"
    if lowered.startswith(("мин", "минут")):
        return "minute"
    if lowered.startswith("час"):
        return "hour"
    if lowered in {"день", "дня", "дней"}:
        return "day"
    if lowered.startswith("недел"):
        return "week"
    if lowered.startswith("месяц"):
        return "month"
    if lowered in {"год", "года", "лет"}:
        return "year"
    if lowered in {"кг"} or lowered.startswith("килограмм"):
        return "kilogram"
    if lowered.startswith("тонн"):
        return "tonne"
    if lowered in {"₽"} or lowered.startswith(("руб", "рубл")):
        return "rouble"
    if lowered.startswith("доллар"):
        return "dollar"
    if lowered in {"€", "евро"}:
        return "euro"
    if lowered == "$":
        return "dollar"
    if lowered == "£":
        return "pound"
    if lowered == "¥":
        return "yen"
    return f"raw:{lowered}"


def _is_subsequence(
    candidate: Sequence[str],
    original: Sequence[str],
) -> bool:
    if not candidate:
        return True
    candidate_index = 0
    for item in original:
        if item == candidate[candidate_index]:
            candidate_index += 1
            if candidate_index == len(candidate):
                return True
    return False


__all__ = [
    "ApplyResult",
    "DEFAULT_STATE_MACHINE_PATH",
    "DISPLAY_CONTEXT_CODE_POINTS",
    "DisplayContext",
    "FixConflictError",
    "FixOutcome",
    "InvalidTransitionError",
    "LimitExceededError",
    "LocationCandidate",
    "MAX_AFTER_CODE_POINTS",
    "MAX_BEFORE_CODE_POINTS",
    "MAX_FINDINGS",
    "MAX_FIXES",
    "MAX_JSON_BYTES",
    "MAX_LOCATE_MATCHES",
    "MAX_PARAGRAPHS",
    "MAX_PROTECTED_SPANS",
    "MAX_RECEIPTS",
    "MAX_RESULT_CODE_POINTS",
    "MAX_SOURCE_CODE_POINTS",
    "ParagraphLocator",
    "ProtectedFragmentError",
    "ProtectedSpan",
    "QuantityAtom",
    "ResolvedClaimSpan",
    "ResolvedFix",
    "SafeFix",
    "SafeFixStateMachine",
    "SourceFormatError",
    "SourceMaterial",
    "StaleFixError",
    "TemporalAtom",
    "UnknownFindingError",
    "UnknownFixError",
    "UnsafeContentChangeError",
    "ValidationError",
    "apply_fixes",
    "approve_fixes",
    "calculate_source_version",
    "load_state_machine",
    "locate_candidates",
    "parse_fixes",
    "paragraph_spans",
    "preview_fixes",
    "transition_fix",
]
