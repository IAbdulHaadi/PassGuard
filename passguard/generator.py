"""Cryptographically secure password and passphrase generation.

Uses Python's `secrets` module, which draws from the operating system's
cryptographically secure random number generator. The `random` module is
NOT used because its output can be predicted.
"""

from __future__ import annotations

import math
import secrets

from .analyzer import dictionary_words

LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/~"
AMBIGUOUS = set("Il1|O0o`'\"")

MIN_LENGTH, MAX_LENGTH = 8, 64
MIN_WORDS, MAX_WORDS = 4, 10
SEPARATORS = {"-": "-", ".": ".", "_": "_", "space": " ", "none": ""}

_rng = secrets.SystemRandom()


def generate_password(
    length: int = 16,
    lowercase: bool = True,
    uppercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict:
    """Return a random password plus the size of the search space it came from."""
    if not isinstance(length, int) or not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")

    pools = [pool for enabled, pool in (
        (lowercase, LOWERCASE), (uppercase, UPPERCASE), (digits, DIGITS), (symbols, SYMBOLS),
    ) if enabled]
    if exclude_ambiguous:
        pools = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in pools]
    if not pools:
        raise ValueError("select at least one character type")

    alphabet = "".join(pools)
    # Guarantee at least one character from every selected type, then fill the rest.
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    _rng.shuffle(chars)

    return {
        "password": "".join(chars),
        "entropy_bits": round(length * math.log2(len(alphabet)), 1),
        "alphabet_size": len(alphabet),
    }


def generate_passphrase(
    words: int = 6,
    separator: str = "-",
    capitalize: bool = True,
    add_number: bool = True,
) -> dict:
    """Return a Diceware-style passphrase built from the EFF large wordlist (7,776 words).

    Six words by default, as the EFF recommends for most uses (about 77 bits).
    """
    if not isinstance(words, int) or not MIN_WORDS <= words <= MAX_WORDS:
        raise ValueError(f"words must be between {MIN_WORDS} and {MAX_WORDS}")
    if separator not in SEPARATORS:
        raise ValueError("unknown separator")

    wordlist = list(dictionary_words())
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    bits = words * math.log2(len(wordlist))
    if add_number:
        position = secrets.randbelow(words)
        chosen[position] += str(secrets.randbelow(100))
        bits += math.log2(100) + math.log2(words)

    return {
        "password": SEPARATORS[separator].join(chosen),
        "entropy_bits": round(bits, 1),
        "wordlist_size": len(wordlist),
    }
