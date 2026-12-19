"""Check a password against the Have I Been Pwned "Pwned Passwords" database.

Privacy: k-anonymity
--------------------
The password itself never leaves this computer. PassGuard hashes it with
SHA-1 and sends only the first 5 characters of that hash to the API. The API
returns every leaked hash starting with those 5 characters (hundreds of
them), and the match is checked locally. The service cannot tell which
password was checked.

SHA-1 is used here only because the Pwned Passwords API is built on it.
It must never be used to store passwords (use bcrypt / Argon2 for that).
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "PassGuard-student-project"


def hash_parts(password: str) -> tuple[str, str]:
    """Return (prefix, suffix) of the uppercase SHA-1 hex digest."""
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def check_breach(password: str, timeout: float = 5.0, opener=urllib.request.urlopen) -> dict:
    """Return how many times the password appears in known data breaches."""
    prefix, suffix = hash_parts(password)
    request = urllib.request.Request(
        API_URL + prefix,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    try:
        with opener(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError):
        return {
            "checked": False,
            "error": "Couldn't reach the breach database. Check your internet connection and try again.",
        }

    count = 0
    for line in body.splitlines():
        candidate, _, times = line.partition(":")
        if candidate.strip().upper() == suffix:
            count = int(times.strip() or 0)
            break

    return {
        "checked": True,
        "found": count > 0,
        "count": count,
        "hash_prefix_sent": prefix,
    }
