import pytest

from piiscan.detectors import find_pii, is_valid_ssn, luhn_check


def kinds(text):
    return [m.kind for m in find_pii(text)]


@pytest.mark.parametrize("card", [
    "4111111111111111",       # Visa test card
    "4111 1111 1111 1111",
    "5555-5555-5555-4444",    # Mastercard test card
    "378282246310005",        # Amex test card
])
def test_luhn_accepts_test_cards(card):
    assert luhn_check(card)


@pytest.mark.parametrize("number", ["1234567890123456", "4111111111111112", "123"])
def test_luhn_rejects_bad_numbers(number):
    assert not luhn_check(number)


@pytest.mark.parametrize("area,group,serial,ok", [
    ("123", "45", "6789", True),
    ("000", "12", "3456", False),
    ("666", "12", "3456", False),
    ("912", "12", "3456", False),
    ("123", "00", "3456", False),
    ("123", "45", "0000", False),
])
def test_ssn_rules(area, group, serial, ok):
    assert is_valid_ssn(area, group, serial) is ok


def test_finds_each_kind():
    text = "ssn 123-45-6789 card 4111 1111 1111 1111 mail a.b@example.com call (404) 555-0123"
    assert sorted(kinds(text)) == ["credit_card", "email", "phone", "ssn"]


def test_invalid_ssn_and_card_not_flagged():
    assert kinds("000-12-3456 and 1234 5678 9012 3456") == []


def test_ssn_not_double_counted_as_phone():
    assert kinds("SSN: 234 56 7890") == ["ssn"]


def test_plain_numbers_and_dates_ignored():
    assert kinds("build 2026.12.19 order 42 version 1.2.3") == []


def test_only_filter():
    text = "a.b@example.com 123-45-6789"
    assert [m.kind for m in find_pii(text, {"email"})] == ["email"]
