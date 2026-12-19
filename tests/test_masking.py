import pytest

from piiscan.masking import mask


@pytest.mark.parametrize("kind,value,expected", [
    ("ssn", "123-45-6789", "***-**-6789"),
    ("credit_card", "4111 1111 1111 1111", "**** **** **** 1111"),
    ("phone", "(404) 555-0123", "(***) ***-0123"),
    ("email", "jane.doe@example.com", "j***@example.com"),
])
def test_mask(kind, value, expected):
    assert mask(kind, value) == expected


def test_mask_never_contains_full_value():
    for kind, value in [("ssn", "123-45-6789"), ("credit_card", "4111111111111111")]:
        assert value not in mask(kind, value)
