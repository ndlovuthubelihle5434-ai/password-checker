from passcheck.strength import check_strength, has_repeats, has_sequence


def test_common_password_is_very_weak():
    assert check_strength("password").score == 0


def test_common_password_check_ignores_case():
    assert check_strength("PASSWORD").score == 0


def test_short_password_is_capped():
    assert check_strength("Xk9#mP2").score <= 1


def test_strong_password():
    assert check_strength("Xk9#mP2$vL7!qR4z").score == 4


def test_empty_password():
    assert check_strength("").score == 0


def test_has_sequence():
    assert has_sequence("abcd")
    assert has_sequence("xx4321xx")
    assert not has_sequence("acbd")


def test_has_repeats():
    assert has_repeats("baaab")
    assert not has_repeats("baab")


def test_feedback_mentions_length_for_short_password():
    result = check_strength("Ab1!xyz")
    assert any("characters" in tip for tip in result.feedback)
