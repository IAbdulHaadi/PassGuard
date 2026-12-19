import string

import pytest

from passguard.generator import AMBIGUOUS, generate_passphrase, generate_password


def test_password_length_and_types():
    for length in (8, 16, 64):
        pw = generate_password(length=length)["password"]
        assert len(pw) == length
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(not c.isalnum() for c in pw)


def test_only_selected_types():
    pw = generate_password(length=20, uppercase=False, digits=False, symbols=False)["password"]
    assert pw.isalpha() and pw.islower()


def test_exclude_ambiguous():
    for _ in range(50):
        pw = generate_password(length=64, exclude_ambiguous=True)["password"]
        assert not set(pw) & AMBIGUOUS


def test_passwords_are_unique():
    assert len({generate_password()["password"] for _ in range(200)}) == 200


def test_invalid_options():
    with pytest.raises(ValueError):
        generate_password(length=4)
    with pytest.raises(ValueError):
        generate_password(lowercase=False, uppercase=False, digits=False, symbols=False)
    with pytest.raises(ValueError):
        generate_passphrase(words=2)
    with pytest.raises(ValueError):
        generate_passphrase(separator="#")


def test_passphrase():
    result = generate_passphrase(words=6, separator="-", capitalize=True, add_number=False)
    words = result["password"].split("-")
    assert len(words) >= 6  # a few EFF words contain hyphens themselves
    assert result["entropy_bits"] == pytest.approx(77.5, abs=0.1)
