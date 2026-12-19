import pytest

from piiscan.detectors import find_pii, is_valid_ipv4
from piiscan.masking import mask


@pytest.mark.parametrize("ip", ["192.168.1.10", "10.0.0.1", "8.8.8.8", "255.255.255.255"])
def test_finds_valid_ips(ip):
    assert [m.kind for m in find_pii(f"client ip={ip} connected")] == ["ip_address"]


@pytest.mark.parametrize("text", ["256.1.1.1", "192.168.01.1", "1.2.3", "1.2.3.4.5", "version 2026.12.19"])
def test_ignores_invalid_ips(text):
    assert [m for m in find_pii(text) if m.kind == "ip_address"] == []


def test_is_valid_ipv4_rules():
    assert is_valid_ipv4(["0", "0", "0", "0"])
    assert not is_valid_ipv4(["300", "1", "1", "1"])
    assert not is_valid_ipv4(["01", "1", "1", "1"])


def test_mask_ip():
    assert mask("ip_address", "192.168.1.10") == "192.***.***.***"
