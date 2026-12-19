import pytest

from passguard.analyzer import analyze, humanize_seconds


@pytest.mark.parametrize("password", ["password", "123456", "qwerty123", "P@ssw0rd!", "iloveyou", "Qwerty@123"])
def test_common_passwords_are_very_weak(password):
    report = analyze(password)
    assert report["score"] == 0
    assert report["checks"]["not_common"] is False
    assert any(p["type"] == "common" for p in report["patterns"])


def test_name_plus_year_is_weak():
    report = analyze("Abdul@2005")
    assert report["score"] <= 1
    kinds = {p["type"] for p in report["patterns"]}
    assert {"word", "date"} <= kinds


def test_patterns_are_detected():
    kinds = lambda pw: {p["type"] for p in analyze(pw)["patterns"]}
    assert "sequence" in kinds("xk7abcdefq")
    assert "keyboard" in kinds("Zq!sdfghj")
    assert "repeat" in kinds("aaaaaaa!")
    assert "date" in kinds("born12/08/1999")


def test_random_password_is_strong():
    report = analyze("Zz9!kL0p_mN3qR7s")
    assert report["score"] == 4
    assert report["patterns"] == []
    assert all(report["checks"].values())


def test_short_password_capped():
    assert analyze("x7#Kq")["score"] <= 1


def test_empty_and_limits():
    assert analyze("")["entropy_bits"] == 0
    with pytest.raises(ValueError):
        analyze("a" * 129)
    with pytest.raises(TypeError):
        analyze(None)


def test_report_shape():
    report = analyze("Mumbai#Rains!Coffee42")
    assert set(report) >= {"score", "label", "entropy_bits", "crack_times", "checks", "patterns", "warnings", "suggestions"}
    assert len(report["crack_times"]) == 3


def test_humanize_seconds():
    assert humanize_seconds(0.5) == "less than a second"
    assert humanize_seconds(90) == "2 minutes"
    assert humanize_seconds(3600 * 24 * 365.3) == "1 year"
