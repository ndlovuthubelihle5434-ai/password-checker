import string

import pytest

from passcheck.generator import (SYMBOLS, generate_passphrase, generate_password,
                                 load_wordlist, passphrase_entropy_bits)

TEST_WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]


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


# --- passphrases ---

def test_bundled_wordlist_loads_and_is_unique():
    words = load_wordlist()
    assert len(words) >= 200
    assert len(words) == len(set(words))


def test_load_wordlist_handles_dice_format(tmp_path):
    f = tmp_path / "words.txt"
    f.write_text("11111\tabacus\n11112\tAbdomen\n\n11113\tabacus\n", encoding="utf-8")
    assert load_wordlist(f) == ["abacus", "abdomen"]


def test_passphrase_word_count_and_words():
    parts = generate_passphrase(words=6, wordlist=TEST_WORDS).split("-")
    assert len(parts) == 6
    assert all(p in TEST_WORDS for p in parts)


def test_passphrase_separator_and_capitalize():
    parts = generate_passphrase(words=4, separator=" ", capitalize=True,
                                wordlist=TEST_WORDS).split(" ")
    assert len(parts) == 4
    assert all(p[0].isupper() for p in parts)


def test_passphrase_too_few_words():
    with pytest.raises(ValueError):
        generate_passphrase(words=2, wordlist=TEST_WORDS)


def test_passphrase_empty_wordlist():
    with pytest.raises(ValueError):
        generate_passphrase(words=4, wordlist=[])


def test_passphrases_are_different():
    assert generate_passphrase(words=6) != generate_passphrase(words=6)


def test_entropy_bits():
    assert passphrase_entropy_bits(5, 1024) == 50
