"""Walk files and folders, run the detectors line by line."""

from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Iterator, Optional

from piiscan.detectors import find_pii
from piiscan.masking import mask

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # skip files over 5 MB
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    column: int
    kind: str
    masked: str

    def to_dict(self) -> dict:
        return asdict(self)


def is_binary(path: Path, sniff: int = 4096) -> bool:
    """Treat a file as binary if its first bytes contain a null byte."""
    with path.open("rb") as f:
        return b"\x00" in f.read(sniff)


def iter_files(paths: Iterable[Path]) -> Iterator[Path]:
    for p in paths:
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not any(part in SKIP_DIRS for part in child.parts):
                    yield child


def scan_file(path: Path, kinds: Optional[set] = None,
              max_bytes: int = DEFAULT_MAX_BYTES) -> Iterator[Finding]:
    try:
        if path.stat().st_size > max_bytes or is_binary(path):
            return
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                for m in sorted(find_pii(line, kinds), key=lambda m: m.start):
                    yield Finding(str(path), line_no, m.start + 1, m.kind, mask(m.kind, m.value))
    except (PermissionError, OSError):
        return  # unreadable file: skip, don't crash the whole scan


def scan(paths: Iterable[Path], kinds: Optional[set] = None,
         max_bytes: int = DEFAULT_MAX_BYTES) -> list[Finding]:
    findings: list[Finding] = []
    for f in iter_files(paths):
        findings.extend(scan_file(f, kinds, max_bytes))
    return findings
