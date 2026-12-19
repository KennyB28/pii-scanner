"""Mask values so reports never contain the raw PII."""


def _last4(value: str) -> str:
    digits = [c for c in value if c.isdigit()]
    return "".join(digits[-4:])


def mask(kind: str, value: str) -> str:
    if kind == "ssn":
        return "***-**-" + _last4(value)
    if kind == "credit_card":
        return "**** **** **** " + _last4(value)
    if kind == "phone":
        return "(***) ***-" + _last4(value)
    if kind == "ip_address":
        return value.split(".")[0] + ".***.***.***"
    if kind == "email":
        local, _, domain = value.partition("@")
        return local[:1] + "***@" + domain
    return "*" * len(value)
