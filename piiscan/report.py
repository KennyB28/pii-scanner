"""Turn findings into a text, JSON or CSV report."""

import csv
import io
import json
from collections import Counter

from piiscan.scanner import Finding

FIELDS = ["file", "line", "column", "kind", "masked"]


def summary(findings: list[Finding]) -> dict:
    return {
        "total": len(findings),
        "files_with_pii": len({f.file for f in findings}),
        "by_kind": dict(Counter(f.kind for f in findings)),
    }


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"summary": summary(findings),
                       "findings": [f.to_dict() for f in findings]}, indent=2)


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS)
    w.writeheader()
    for f in findings:
        w.writerow(f.to_dict())
    return buf.getvalue()


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "No PII found."
    lines = [f"{f.file}:{f.line}:{f.column}  {f.kind:<12} {f.masked}" for f in findings]
    s = summary(findings)
    kinds = ", ".join(f"{k}: {v}" for k, v in sorted(s["by_kind"].items()))
    lines.append("")
    lines.append(f"{s['total']} finding(s) in {s['files_with_pii']} file(s)  ({kinds})")
    return "\n".join(lines)


FORMATTERS = {"text": to_text, "json": to_json, "csv": to_csv}
