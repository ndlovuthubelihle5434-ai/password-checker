"""Password strength checking: length, variety, common passwords, patterns."""
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA_FILE = Path(__file__).parent / "common_passwords.txt"
LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]


@dataclass
class StrengthResult:
    score: int  # 0 (very weak) to 4 (very strong)
    label: str
    feedback: list[str] = field(default_factory=list)


@lru_cache(maxsize=1)
def load_common_passwords() -> frozenset[str]:
    """Load the bundled list of common passwords (lowercased)."""
    if not DATA_FILE.exists():
        return frozenset()
    with open(DATA_FILE, encoding="utf-8") as f:
        return frozenset(line.strip().lower() for line in f if line.strip())


def has_sequence(password: str, length: int = 4) -> bool:
    """True if the password contains an ascending/descending run like 'abcd' or '4321'."""
    lowered = password.lower()
    for i in range(len(lowered) - length + 1):
        codes = [ord(c) for c in lowered[i:i + length]]
        steps = {codes[j + 1] - codes[j] for j in range(length - 1)}
        if steps == {1} or steps == {-1}:
            return True
    return False


def has_repeats(password: str, count: int = 3) -> bool:
    """True if any character repeats `count` or more times in a row."""
    return re.search(r"(.)\1{%d,}" % (count - 1), password) is not None


def check_strength(password: str) -> StrengthResult:
    """Score a password from 0 to 4 and explain how to improve it."""
    if not password:
        return StrengthResult(0, LABELS[0], ["Password is empty."])

    if password.lower() in load_common_passwords():
        return StrengthResult(0, LABELS[0],
                              ["This is a very common password. Attackers try these first."])

    feedback: list[str] = []
    points = 0

    for threshold in (8, 12, 16):
        if len(password) >= threshold:
            points += 1
    if len(password) < 12:
        feedback.append("Use at least 12 characters (16+ is better).")

    classes = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ]
    if sum(classes) >= 3:
        points += 1
    else:
        feedback.append("Mix lowercase, uppercase, numbers and symbols.")

    if has_repeats(password):
        points -= 1
        feedback.append("Avoid repeating the same character (like 'aaa').")
    if has_sequence(password):
        points -= 1
        feedback.append("Avoid sequences like 'abcd' or '1234'.")

    score = max(0, min(4, points))
    if len(password) < 8:
        score = min(score, 1)
        feedback.insert(0, "Too short. Under 8 characters is easy to brute-force.")

    return StrengthResult(score, LABELS[score], feedback)
