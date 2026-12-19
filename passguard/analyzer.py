"""Password strength analysis for PassGuard.

How it works
------------
A naive checker only counts character types. Real attackers don't guess
characters one by one: they try common passwords, dictionary words, keyboard
patterns, dates and sequences first. So PassGuard:

1. finds every guessable *pattern* inside the password (common password,
   dictionary word, sequence, keyboard walk, repeat, year or date),
2. gives each pattern a cost in bits (how many guesses it takes to hit it),
3. picks the cheapest way to build the whole password out of those patterns
   plus random characters (dynamic programming),
4. turns that number of bits into a score, crack-time estimates and advice.

Nothing in this module stores, prints or logs the password.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"
MAX_LENGTH = 128

# Attack speeds used for crack-time estimates (guesses per second).
ATTACK_SCENARIOS = [
    {
        "id": "online",
        "name": "Online attack on a website with rate limiting",
        "rate": 100 / 3600,  # 100 guesses per hour
        "rate_label": "100 guesses / hour",
    },
    {
        "id": "offline_slow",
        "name": "Offline attack on a stolen database hashed with bcrypt",
        "rate": 1e4,
        "rate_label": "10 thousand guesses / second",
    },
    {
        "id": "offline_fast",
        "name": "Offline attack on a stolen database hashed with MD5 / SHA-1 (GPU)",
        "rate": 1e10,
        "rate_label": "10 billion guesses / second",
    },
]

SCORE_LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
# Entropy thresholds (bits) for scores 1..4.
SCORE_THRESHOLDS = [28, 36, 60, 80]

LEET_MAP = {
    "4": "a", "@": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g",
    "1": "i", "!": "i", "|": "i", "0": "o", "$": "s", "5": "s",
    "7": "t", "+": "t", "2": "z",
}

KEYBOARD_PATTERNS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
    "zaq1xsw2cde3vfr4bgt5nhy6mju7",
    "1q2w3e4r5t6y7u8i9o0p",
    "q1w2e3r4t5y6u7i8o9p0",
    "qazwsxedcrfvtgbyhnujmikolp",
]


@dataclass
class Match:
    """A guessable piece of the password between start (inclusive) and end (exclusive)."""

    kind: str
    start: int
    end: int
    token: str
    bits: float
    detail: str = ""


# ---------------------------------------------------------------------------
# Word lists
# ---------------------------------------------------------------------------

@lru_cache(maxsize=None)
def _load_ranked(filename: str) -> dict[str, int]:
    ranked: dict[str, int] = {}
    with open(DATA_DIR / filename, encoding="utf-8") as handle:
        rank = 0
        for line in handle:
            word = line.strip().lower()
            if not word or word.startswith("#") or word in ranked:
                continue
            rank += 1
            ranked[word] = rank
    return ranked


def common_passwords() -> dict[str, int]:
    return _load_ranked("common_passwords.txt")


def dictionary_words() -> dict[str, int]:
    return _load_ranked("eff_large_wordlist.txt")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def charset_size(password: str) -> int:
    size = 0
    if any(c.islower() and c.isascii() for c in password):
        size += 26
    if any(c.isupper() and c.isascii() for c in password):
        size += 26
    if any(c.isdigit() and c.isascii() for c in password):
        size += 10
    if any(c.isascii() and not c.isalnum() for c in password):
        size += 33
    if any(not c.isascii() for c in password):
        size += 100
    return max(size, 10)


def _case_bits(token: str) -> float:
    """Extra bits needed to guess the capitalisation of a word."""
    letters = [c for c in token if c.isalpha()]
    upper = sum(c.isupper() for c in letters)
    lower = len(letters) - upper
    if upper == 0:
        return 0.0
    if lower == 0 or (upper == 1 and (token[0].isupper() or token[-1].isupper())):
        return 1.0  # ALL CAPS, Capitalised or lastletteR: attackers try these first
    possibilities = sum(math.comb(len(letters), k) for k in range(1, min(upper, lower) + 1))
    return math.log2(max(possibilities, 2))


def _unleet_variants(token: str) -> list[tuple[str, int]]:
    """Return (plain_text, substitutions_used) variants of a leetspeak token."""
    variants = []
    for one in ("i", "l"):
        mapping = dict(LEET_MAP, **{"1": one})
        plain = "".join(mapping.get(c, c) for c in token)
        subs = len({c for c in token if c in mapping})
        variants.append((plain, subs))
    return variants


def _date_is_valid(day: int, month: int, year: int) -> bool:
    try:
        date(year, month, day)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Pattern matchers
# ---------------------------------------------------------------------------

def _dictionary_matches(password: str) -> list[Match]:
    matches: list[Match] = []
    lower = password.lower()
    common = common_passwords()
    words = dictionary_words()
    n = len(password)
    for i in range(n):
        for j in range(i + 3, min(n, i + 32) + 1):
            token = password[i:j]
            raw = lower[i:j]
            candidates = [(raw, 0)] + [v for v in _unleet_variants(raw) if v[0] != raw]
            for plain, subs in candidates:
                leet_bits = float(subs)
                case_bits = _case_bits(token)
                if plain in common and (len(plain) >= 4 or j - i == n):
                    bits = math.log2(common[plain] + 1) + case_bits + leet_bits
                    matches.append(Match("common", i, j, token, bits,
                                         "leetspeak version of a common password" if subs else "common password"))
                elif plain in words and len(plain) >= 4:
                    bits = math.log2(len(words)) + case_bits + leet_bits
                    matches.append(Match("dictionary", i, j, token, bits,
                                         "leetspeak dictionary word" if subs else "dictionary word"))
    return matches


def _word_like_matches(password: str) -> list[Match]:
    """Pronounceable letter runs that look like a word or name outside our lists.

    Real cracking dictionaries hold hundreds of thousands of words and names,
    so any readable word costs an attacker roughly log2(100,000) ≈ 17 bits.
    """
    matches: list[Match] = []
    # Words are lowercase, Capitalised or ALL CAPS, so camelCase splits into separate words.
    word_shape = re.compile(r"[A-Z]?[a-z]{3,14}|[A-Z]{4,15}")
    leet_text = "".join(LEET_MAP.get(c, c) for c in password)  # 1:1 mapping keeps positions
    for text, is_leet in ((password, False), (leet_text, True)):
        for m in word_shape.finditer(text):
            start, end = m.start(), m.end()
            # A word starts and ends with a real letter: "Abdul@" is the word "Abdul" plus a symbol.
            while start < end and not password[start].isalpha():
                start += 1
            while end > start and not password[end - 1].isalpha():
                end -= 1
            if end - start < 4:
                continue
            original = password[start:end]
            plain = text[start:end].lower()
            substituted = [c for c in original if not c.isalpha()]
            if is_leet and not substituted:
                continue  # same as the plain match
            if len(substituted) > len(original) / 3:
                continue  # too many symbols to be a disguised word
            vowels = sum(c in "aeiouy" for c in plain)
            if vowels / len(plain) < 0.25 or re.search(r"[^aeiouy]{4,}", plain):
                continue  # not pronounceable, so probably random
            subs = len(set(substituted))
            bits = math.log2(100_000) + _case_bits(original) + subs
            matches.append(Match("word", start, end, original, bits,
                                 "leetspeak word or name" if subs else "word or name"))
    return matches


def _sequence_matches(password: str) -> list[Match]:
    matches: list[Match] = []
    n = len(password)
    i = 0
    while i < n - 2:
        delta = ord(password[i + 1]) - ord(password[i])
        if delta in (1, -1) and _same_class(password[i], password[i + 1]):
            j = i + 1
            while j + 1 < n and ord(password[j + 1]) - ord(password[j]) == delta and _same_class(password[j], password[j + 1]):
                j += 1
            if j - i + 1 >= 3:
                token = password[i:j + 1]
                first = token[0]
                if first in "aA1z9Z0":
                    base = 1.0
                elif first.isdigit():
                    base = math.log2(10)
                else:
                    base = math.log2(26)
                bits = base + math.log2(len(token)) + (1.0 if delta < 0 else 0.0)
                matches.append(Match("sequence", i, j + 1, token, bits, "sequence"))
                i = j
                continue
        i += 1
    return matches


def _same_class(a: str, b: str) -> bool:
    return (a.isdigit() and b.isdigit()) or (a.islower() and b.islower()) or (a.isupper() and b.isupper())


def _keyboard_matches(password: str) -> list[Match]:
    matches: list[Match] = []
    lower = password.lower()
    n = len(password)
    rows = KEYBOARD_PATTERNS + [p[::-1] for p in KEYBOARD_PATTERNS]
    for i in range(n):
        for j in range(n, i + 3, -1):  # longest first, minimum length 4
            token = lower[i:j]
            if any(token in row for row in rows):
                bits = math.log2(len(rows) * 10) + math.log2(len(token)) + _case_bits(password[i:j])
                matches.append(Match("keyboard", i, j, password[i:j], bits, "keyboard pattern"))
                break
    return matches


def _repeat_matches(password: str) -> list[Match]:
    matches: list[Match] = []
    for m in re.finditer(r"(.)\1{2,}", password):
        token = m.group(0)
        bits = math.log2(charset_size(token)) + math.log2(len(token))
        matches.append(Match("repeat", m.start(), m.end(), token, bits, "repeated character"))
    for m in re.finditer(r"(.{2,}?)\1+", password):
        block = m.group(1)
        token = m.group(0)
        if len(set(token)) == 1:
            continue  # already covered above
        bits = _min_bits(block) + math.log2(len(token) // len(block))
        matches.append(Match("repeat", m.start(), m.end(), token, bits, "repeated block"))
    return matches


def _date_matches(password: str) -> list[Match]:
    matches: list[Match] = []
    for m in re.finditer(r"(?<!\d)(19\d\d|20[0-3]\d)(?!\d)", password):
        matches.append(Match("date", m.start(), m.end(), m.group(0), math.log2(140), "year"))
    for m in re.finditer(r"(?<!\d)(\d{1,2})[-/.]?(\d{1,2})[-/.]?(\d{2}|\d{4})(?!\d)", password):
        a, b, y = (int(g) for g in m.groups())
        year = y if y > 99 else (1900 + y if y > 30 else 2000 + y)
        if 1900 <= year <= 2039 and (_date_is_valid(a, b, year) or _date_is_valid(b, a, year)):
            bits = math.log2(366 * (140 if y > 99 else 100))
            matches.append(Match("date", m.start(), m.end(), m.group(0), bits, "date"))
    for m in re.finditer(r"(?<!\d)(19\d\d|20[0-3]\d)[-/.]?(\d{2})[-/.]?(\d{2})(?!\d)", password):
        y, mo, d = (int(g) for g in m.groups())
        if _date_is_valid(d, mo, y):
            matches.append(Match("date", m.start(), m.end(), m.group(0), math.log2(366 * 140), "date"))
    return matches


def find_patterns(password: str) -> list[Match]:
    return (
        _dictionary_matches(password)
        + _word_like_matches(password)
        + _sequence_matches(password)
        + _keyboard_matches(password)
        + _repeat_matches(password)
        + _date_matches(password)
    )


# ---------------------------------------------------------------------------
# Core estimate
# ---------------------------------------------------------------------------

def _best_split(password: str) -> tuple[float, list[Match]]:
    """Cheapest way (in bits) to guess the password as patterns + random characters."""
    n = len(password)
    if n == 0:
        return 0.0, []
    brute_bits = math.log2(charset_size(password))
    matches = find_patterns(password)
    by_end: dict[int, list[Match]] = {}
    for match in matches:
        by_end.setdefault(match.end, []).append(match)

    best = [0.0] + [math.inf] * n
    back: list[Match | None] = [None] * (n + 1)
    for j in range(1, n + 1):
        best[j] = best[j - 1] + brute_bits
        back[j] = None
        for match in by_end.get(j, []):
            # +1 bit per pattern: the attacker also has to guess the order of the pieces.
            candidate = best[match.start] + match.bits + 1
            if candidate < best[j]:
                best[j] = candidate
                back[j] = match

    used: list[Match] = []
    j = n
    while j > 0:
        match = back[j]
        if match is None:
            j -= 1
        else:
            used.append(match)
            j = match.start
    used.reverse()
    total = min(best[n], n * brute_bits)
    if total == n * brute_bits:
        used = []
    return total, used


def _min_bits(password: str) -> float:
    return _best_split(password)[0]


def humanize_seconds(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = [
        ("second", 60), ("minute", 60), ("hour", 24), ("day", 30.44),
        ("month", 12), ("year", 100), ("century", math.inf),
    ]
    value = seconds
    for name, size in units:
        if value < size:
            rounded = int(round(value))
            if rounded == 1:
                return f"1 {name}"
            plural = "centuries" if name == "century" else name + "s"
            return f"{rounded:,} {plural}"
        value /= size
    return "centuries"


def crack_time(bits: float, rate: float) -> str:
    # On average an attacker finds the password after searching half the space.
    log10_seconds = (bits - 1) * math.log10(2) - math.log10(rate)
    if log10_seconds > 12:  # more than ~30,000 years
        return "centuries"
    return humanize_seconds(10 ** log10_seconds)


def score_for_bits(bits: float) -> int:
    score = 0
    for threshold in SCORE_THRESHOLDS:
        if bits >= threshold:
            score += 1
    return score


def analyze(password: str) -> dict:
    """Analyse a password and return a JSON-serialisable report."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if len(password) > MAX_LENGTH:
        raise ValueError(f"password must be {MAX_LENGTH} characters or fewer")

    length = len(password)
    bits, used = _best_split(password)
    common = common_passwords()
    is_common = password.lower() in common or any(
        plain in common for plain, _ in _unleet_variants(password.lower())
    )

    score = score_for_bits(bits)
    if is_common:
        score = 0
    elif length < 8:
        score = min(score, 1)

    checks = {
        "length_12": length >= 12,
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "number": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() for c in password),
        "not_common": not is_common and not any(m.kind == "common" for m in used),
        "no_patterns": not used,
    }

    patterns = [
        {"type": m.kind, "token": m.token, "description": m.detail}
        for m in used
    ]

    return {
        "length": length,
        "charset_size": charset_size(password) if password else 0,
        "entropy_bits": round(bits, 1),
        "score": score,
        "label": SCORE_LABELS[score],
        "crack_times": [
            {"id": s["id"], "scenario": s["name"], "rate": s["rate_label"], "time": crack_time(bits, s["rate"])}
            for s in ATTACK_SCENARIOS
        ],
        "checks": checks,
        "patterns": patterns,
        "warnings": _warnings(password, used, is_common, score),
        "suggestions": _suggestions(password, score, checks),
    }


def _warnings(password: str, used: list[Match], is_common: bool, score: int) -> list[str]:
    warnings: list[str] = []
    # In a strong password, words are fine: that is how passphrases work.
    if score >= 3:
        used = [m for m in used if m.kind not in ("dictionary", "word")]
    if is_common:
        warnings.append("This is one of the most common passwords. Attackers try it in the first few seconds.")
    if len(password) < 8:
        warnings.append("Too short: passwords under 8 characters can be brute-forced quickly.")
    seen: set[str] = set()
    for m in used:
        key = m.kind if m.kind != "common" else "common-part"
        if key in seen:
            continue
        seen.add(key)
        if m.kind == "common" and not is_common:
            warnings.append(f"Contains a common password (“{m.token}”). Adding numbers or symbols to it barely helps.")
        elif m.kind == "dictionary":
            warnings.append(f"Contains a dictionary word (“{m.token}”). Dictionary attacks try words first.")
        elif m.kind == "word":
            warnings.append(f"Contains a word or name (“{m.token}”). Cracking lists include millions of words and names.")
        elif m.kind == "sequence":
            warnings.append(f"Contains a sequence (“{m.token}”) that is easy to guess.")
        elif m.kind == "keyboard":
            warnings.append(f"Contains a keyboard pattern (“{m.token}”).")
        elif m.kind == "repeat":
            warnings.append(f"Contains repeated characters (“{m.token}”).")
        elif m.kind == "date":
            warnings.append(f"Contains a year or date (“{m.token}”). Birthdays and years are easy to guess.")
    if any("leetspeak" in m.detail for m in used):
        warnings.append("Swapping letters for look-alike symbols (p@ssw0rd) doesn't fool cracking tools.")
    return warnings


def _suggestions(password: str, score: int, checks: dict) -> list[str]:
    if not password:
        return []
    suggestions: list[str] = []
    if score >= 3:
        suggestions.append("Good password. Use it for one account only and store it in a password manager.")
        suggestions.append("Turn on multi-factor authentication (MFA) for extra protection.")
        return suggestions
    if not checks["length_12"]:
        suggestions.append("Make it longer: aim for at least 12 characters. Length matters more than complexity.")
    if not checks["no_patterns"] or not checks["not_common"]:
        suggestions.append("Avoid names, words, dates and keyboard patterns, or use several random words together.")
    missing = [name for key, name in (("uppercase", "uppercase letters"), ("number", "numbers"), ("symbol", "symbols")) if not checks[key]]
    if missing and len(password) < 16:
        suggestions.append("Mix in " + ", ".join(missing) + ".")
    suggestions.append("Try a passphrase of 6 random words, e.g. from the PassGuard generator.")
    return suggestions
