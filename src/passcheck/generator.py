"""Secure random password generation using the `secrets` module."""
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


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
