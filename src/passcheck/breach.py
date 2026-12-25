"""Check a password against Have I Been Pwned using k-anonymity.

Only the first 5 characters of the password's SHA-1 hash are sent to the API.
The full password (and full hash) never leave this computer.
"""
import hashlib

import requests

API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCheckError(Exception):
    """Raised when the breach API cannot be reached."""


def sha1_hash(password: str) -> str:
    # SHA-1 is used only because the HIBP API requires it, not for security.
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(password: str) -> tuple[str, str]:
    """Return (prefix, suffix): the 5-char prefix sent to the API and the rest."""
    digest = sha1_hash(password)
    return digest[:5], digest[5:]


def parse_response(body: str, suffix: str) -> int:
    """Find our hash suffix in the API response and return its breach count."""
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix:
            return int(count.strip() or 0)
    return 0


def check_breach(password: str, timeout: float = 5.0) -> int:
    """Return how many times the password appears in known breaches (0 = not found)."""
    prefix, suffix = split_hash(password)
    try:
        response = requests.get(
            API_URL + prefix,
            headers={"Add-Padding": "true", "User-Agent": "passcheck-portfolio-project"},
            timeout=timeout,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise BreachCheckError(f"Could not reach the breach API: {exc}") from exc
    return parse_response(response.text, suffix)
