import string

import pytest

from passcheck.generator import SYMBOLS, generate_password


def test_length():
    assert len(generate_password(20)) == 20


def test_contains_every_character_type():
    for _ in range(50):
        pw = generate_password(12)
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_no_symbols_option():
    for _ in range(50):
        assert all(c.isalnum() for c in generate_password(16, use_symbols=False))


def test_too_short_raises():
    with pytest.raises(ValueError):
        generate_password(4)


def test_passwords_are_different():
    assert generate_password(16) != generate_password(16)
