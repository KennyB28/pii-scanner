"""Regex detectors plus validators that cut false positives."""

import re
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

# SSN: 123-45-6789 or 123 45 6789. Bare 9-digit numbers are skipped on purpose:
# they match too many IDs and order numbers.
SSN_RE = re.compile(r"(?<!\d)(\d{3})[- ](\d{2})[- ](\d{4})(?!\d)")

# Card: 13 to 19 digits, optionally split by single spaces or dashes.
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# US phone: (404) 555-0123, 404-555-0123, 404.555.0123, +1 404 555 0123
PHONE_RE = re.compile(
    r"(?<![\d-])(?:\+?1[ .-]?)?\(?([2-9]\d{2})\)?[ .-]?([2-9]\d{2})[ .-]?(\d{4})(?![\d-])"
)

# IPv4: four groups of 1-3 digits separated by dots, e.g. 192.168.1.10
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")


def is_valid_ssn(area: str, group: str, serial: str) -> bool:
    """SSA rules: area can't be 000, 666 or 900-999; group can't be 00; serial can't be 0000."""
    if area == "000" or area == "666" or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def luhn_check(number: str) -> bool:
    """Luhn checksum used by every major card network."""
    digits = [int(d) for d in number if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    # From the right, double every second digit; subtract 9 if it goes over 9.
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_valid_ipv4(parts: list[str]) -> bool:
    """Each of the 4 parts must be 0-255, with no leading zeros (so '01' is invalid)."""
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        if int(part) > 255:
            return False
    return True


@dataclass(frozen=True)
class Match:
    kind: str
    value: str
    start: int
    end: int


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern
    validate: Optional[Callable[[re.Match], bool]] = None


def _ssn_ok(m: re.Match) -> bool:
    return is_valid_ssn(m.group(1), m.group(2), m.group(3))


def _ip_ok(m: re.Match) -> bool:
    return is_valid_ipv4([m.group(1), m.group(2), m.group(3), m.group(4)])


def _card_ok(m: re.Match) -> bool:
    raw = m.group(0)
    # Mixed separators ("4111-1111 1111") are almost never real cards.
    if "-" in raw and " " in raw:
        return False
    return luhn_check(raw)


DETECTORS = [
    Detector("ssn", SSN_RE, _ssn_ok),
    Detector("credit_card", CARD_RE, _card_ok),
    Detector("email", EMAIL_RE),
    Detector("phone", PHONE_RE),
    Detector("ip_address", IPV4_RE, _ip_ok),
]


def find_pii(text: str, kinds: Optional[set] = None) -> Iterator[Match]:
    """Yield every PII match in text. Spans already claimed by an earlier detector are skipped,
    so an SSN isn't also reported as a phone number."""
    taken: list[tuple[int, int]] = []
    for det in DETECTORS:
        if kinds and det.kind not in kinds:
            continue
        for m in det.pattern.finditer(text):
            if det.validate and not det.validate(m):
                continue
            s, e = m.span()
            if any(s < te and ts < e for ts, te in taken):
                continue
            taken.append((s, e))
            yield Match(det.kind, m.group(0), s, e)
