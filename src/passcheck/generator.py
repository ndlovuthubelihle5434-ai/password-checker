"""Secure random password and passphrase generation using the `secrets` module."""
import math
import secrets
import string
from pathlib import Path
from typing import Optional

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
WORDLIST_FILE = Path(__file__).parent / "wordlist.txt"


def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Generate a random password containing every selected character type."""
    if length < 8:
        raise ValueError("Length must be at least 8")

    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        pools.append(SYMBOLS)

    all_chars = "".join(pools)
    # Guarantee at least one character from each pool, then fill the rest.
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(all_chars) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def load_wordlist(path: Path = WORDLIST_FILE) -> list[str]:
    """Load words from a file, one per line.

    Lines may also look like '11111<tab>abacus' (the dice format used by the
    EFF word lists), so a downloaded EFF list works without editing.
    Duplicates are removed, keeping the original order.
    """
    words = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if parts:
                words.append(parts[-1].lower())
    return list(dict.fromkeys(words))


def generate_passphrase(words: int = 5, separator: str = "-",
                        capitalize: bool = False,
                        wordlist: Optional[list[str]] = None) -> str:
    """Generate a passphrase made of random words, e.g. 'maple-river-ocean-clock-brave'."""
    if words < 3:
        raise ValueError("Use at least 3 words")
    if wordlist is None:
        wordlist = load_wordlist()
    if not wordlist:
        raise ValueError("The word list is empty")

    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    return separator.join(chosen)


def passphrase_entropy_bits(words: int, wordlist_size: int) -> float:
    """Bits of entropy: each word adds log2(list size) bits."""
    return words * math.log2(wordlist_size)
