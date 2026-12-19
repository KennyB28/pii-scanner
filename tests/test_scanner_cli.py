import json

from piiscan.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FOUND, main
from piiscan.scanner import scan


def test_scan_folder_reports_line_numbers(tmp_path):
    (tmp_path / "a.txt").write_text("hello\nemail me: x@example.com\n")
    findings = scan([tmp_path])
    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].kind == "email"


def test_skips_binary_files(tmp_path):
    (tmp_path / "img.bin").write_bytes(b"\x00\x01 123-45-6789")
    assert scan([tmp_path]) == []


def test_skips_git_folder(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("123-45-6789")
    assert scan([tmp_path]) == []


def test_skips_large_files(tmp_path):
    (tmp_path / "big.txt").write_text("123-45-6789\n" * 10)
    assert scan([tmp_path], max_bytes=10) == []


def test_raw_values_never_in_report(tmp_path, capsys):
    (tmp_path / "f.txt").write_text("123-45-6789 4111111111111111")
    main(["scan", str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    assert "123-45-6789" not in out and "4111111111111111" not in out


def test_exit_codes(tmp_path):
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing here")
    dirty = tmp_path / "dirty.txt"
    dirty.write_text("x@example.com")
    assert main(["scan", str(clean)]) == EXIT_CLEAN
    assert main(["scan", str(dirty)]) == EXIT_FOUND
    assert main(["scan", str(tmp_path / "missing")]) == EXIT_ERROR


def test_json_report_to_file(tmp_path):
    (tmp_path / "f.txt").write_text("x@example.com\n123-45-6789\n")
    out = tmp_path / "report.json"
    main(["scan", str(tmp_path / "f.txt"), "--format", "json", "--out", str(out)])
    data = json.loads(out.read_text())
    assert data["summary"]["total"] == 2
    assert data["summary"]["by_kind"] == {"ssn": 1, "email": 1}
