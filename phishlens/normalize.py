"""Text normalization, confusable skeletons, distance, and entropy.

Pure functions, no network, deterministic. This is where homograph and
Arabic-dialect tricks get flattened into something comparable.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

# Cyrillic / Greek / Armenian letters that render like Latin ones, plus
# common digit-for-letter swaps. Keys are single characters.
CONFUSABLES = {
    # Cyrillic lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "г": "r",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h",
    "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "І": "i",
    # Greek lookalikes
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
    "χ": "x", "ι": "i", "ε": "e", "υ": "u", "ω": "w", "β": "b",
    "η": "n", "μ": "u", "π": "n",
    # Armenian lookalikes
    "ո": "n", "ց": "g", "ս": "u", "օ": "o",
    # Digit / symbol swaps used in typosquats
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "@": "a", "$": "s", "!": "i", "|": "l",
}

# Multi-character visual swaps, applied after single characters.
_DIGRAPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"))


def skeleton(text: str) -> str:
    """Flatten a label to its visual skeleton for brand comparison.

    ``pаypal`` (Cyrillic а), ``paypa1``, and ``rnicrosoft`` all collapse
    toward the brand they imitate. Hyphens and underscores are dropped so
    ``pay-pal`` and ``paypal`` compare equal.
    """
    out = []
    for char in text.lower():
        out.append(CONFUSABLES.get(char, char))
    flat = "".join(out)
    for source, target in _DIGRAPHS:
        flat = flat.replace(source, target)
    return re.sub(r"[^a-z0-9]", "", flat)


def confusable_chars(text: str) -> list[str]:
    """Non-Latin characters in *text* that imitate Latin letters."""
    seen: list[str] = []
    for char in text:
        if char in CONFUSABLES and ord(char) > 127 and char not in seen:
            seen.append(char)
    return seen


_SCRIPT_RANGES = (
    ("latin", ((0x0041, 0x005A), (0x0061, 0x007A), (0x00C0, 0x024F))),
    ("cyrillic", ((0x0400, 0x04FF),)),
    ("greek", ((0x0370, 0x03FF),)),
    ("arabic", ((0x0600, 0x06FF), (0x0750, 0x077F))),
    ("hebrew", ((0x0590, 0x05FF),)),
    ("armenian", ((0x0530, 0x058F),)),
    ("cjk", ((0x4E00, 0x9FFF),)),
    ("hangul", ((0xAC00, 0xD7AF),)),
)


def scripts_in(text: str) -> set[str]:
    """Writing systems present among the letters of *text*."""
    found: set[str] = set()
    for char in text:
        if not char.isalpha():
            continue
        code = ord(char)
        for name, ranges in _SCRIPT_RANGES:
            if any(low <= code <= high for low, high in ranges):
                found.add(name)
                break
        else:
            found.add("other")
    return found


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insert / delete / substitute)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,                       # delete
                current[j - 1] + 1,                    # insert
                previous[j - 1] + (char_a != char_b),  # substitute
            ))
        previous = current
    return previous[-1]


def shannon_entropy(text: str) -> float:
    """Bits of entropy per character; random-looking strings score high."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


_ARABIC_DIACRITICS = re.compile(r"[ً-ٰٟـ]")
_ARABIC_FOLDS = str.maketrans({
    "إ": "ا", "أ": "ا", "آ": "ا", "ٱ": "ا",
    "ى": "ي", "ة": "ه", "ؤ": "و", "ئ": "ي",
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
    "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
    "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
})


def normalize_arabic(text: str) -> str:
    """Fold Arabic spelling variants so phrase matching is not brittle.

    Diacritics and tatweel are stripped; إ/أ/آ become ا, ة becomes ه,
    ى becomes ي, and Arabic-Indic digits become Western digits. Phrase
    lists in the text analyzer are written in this folded form.
    """
    text = unicodedata.normalize("NFKC", text)
    text = _ARABIC_DIACRITICS.sub("", text)
    return text.translate(_ARABIC_FOLDS)


def normalize_message(text: str) -> str:
    """Lowercase + Arabic-fold + collapse whitespace, for phrase checks."""
    text = normalize_arabic(text).lower()
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff]", "", text)
    return re.sub(r"\s+", " ", text).strip()
