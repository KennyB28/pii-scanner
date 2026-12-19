# piiscan

A command-line tool that scans files and folders for **exposed personal data (PII)**: US Social Security numbers, credit card numbers, email addresses, US phone numbers and IPv4 addresses. It reports where each one is (file, line, column) and **masks every value**, so the report itself never leaks the data it found.

![tests](https://github.com/KennyB28/pii-scanner/actions/workflows/tests.yml/badge.svg)

## Why I built it

Personal data ends up in places it shouldn't: log files, CSV exports, config files, support tickets pasted into notes. Privacy programs start with knowing *where* personal data lives (data discovery and mapping) before you can protect it, minimize it or delete it. `piiscan` is a small, dependency-free version of that first step, and it can run in CI to stop PII from being committed to a repo.

## Features

- Detects **SSNs, credit cards, emails, US phone numbers and IPv4 addresses**
- **Cuts false positives** with real validation, not just regex:
  - Credit cards must pass the **Luhn checksum** (the check digit every card network uses)
  - SSNs must follow **Social Security Administration rules** (no `000`, `666` or `9xx` area, no `00` group, no `0000` serial)
  - IPv4 addresses must have 4 parts from 0 to 255 with no leading zeros
  - An SSN isn't double-counted as a phone number
- **Masks** values in all output (`***-**-6789`, `**** **** **** 1111`, `j***@example.com`)
- **Text, JSON or CSV** reports, with a summary by type
- Skips binary files, oversized files and folders like `.git`, `node_modules` and `.venv`
- **CI-friendly exit codes**: `0` clean, `1` PII found, `2` error
- No third-party dependencies (standard library only); 41 pytest tests run on GitHub Actions

## Install

```bash
git clone https://github.com/KennyB28/pii-scanner.git
cd pii-scanner
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Usage

```bash
piiscan scan samples                                   # readable report on screen
piiscan scan samples --format json --out report.json   # JSON file
piiscan scan logs/ exports/ --format csv --out report.csv
piiscan scan . --only ssn credit_card                  # only some types
piiscan scan big-folder --max-size-mb 20
```

You can also run it without installing: `python -m piiscan scan samples`.

### Example output

```
samples/app.log:2:46  email        j***@example.com
samples/app.log:2:78  credit_card  **** **** **** 0005
samples/app.log:3:59  ssn          ***-**-8901
samples/app.log:5:45  ip_address   203.***.***.***
samples/fake-customer-export.csv:2:17  email        t***@example.com
samples/fake-customer-export.csv:2:38  phone        (***) ***-0123
samples/fake-customer-export.csv:2:53  ssn          ***-**-6789
samples/fake-customer-export.csv:2:65  credit_card  **** **** **** 1111
...

12 finding(s) in 2 file(s)  (credit_card: 3, email: 3, ip_address: 1, phone: 2, ssn: 3)
```

Row 3 of the sample CSV has an invalid SSN (`000-...`) and a card number that fails Luhn, and neither is flagged.

### Use it in CI

Because it exits with `1` when it finds PII, you can fail a build:

```yaml
- run: pip install git+https://github.com/KennyB28/pii-scanner.git
- run: piiscan scan . --only ssn credit_card
```

## How it works

| File | Job |
| --- | --- |
| `piiscan/detectors.py` | One regex per PII type, plus validators (`luhn_check`, `is_valid_ssn`) and overlap handling |
| `piiscan/masking.py` | Masks each value, keeping only the last 4 digits (or first letter + domain for email) |
| `piiscan/scanner.py` | Walks folders, skips binary/large files, scans line by line, returns `Finding` records |
| `piiscan/report.py` | Builds text, JSON and CSV reports and the summary |
| `piiscan/cli.py` | `argparse` command line and exit codes |

## Limits

- Regex-based, so it finds *formatted* data. It won't catch names, street addresses or an SSN written as 9 digits with no separators (skipped on purpose, since that matches too many order numbers and IDs).
- Plain-text files only; PDFs, Word files and images aren't read.
- US formats only for SSN and phone.

## Future work

- Detect more types (IBAN, passport numbers, IPv6 addresses, API keys)
- Read PDF and .docx files
- `--redact` mode that writes masked copies of files
- A confidence score using context words ("SSN:", "card")
- A pre-commit hook

## Test data

Everything in `samples/` and `tests/` is **fake**: published payment test card numbers, made-up SSNs, `example.com` emails and 555 phone numbers.

## License

MIT
