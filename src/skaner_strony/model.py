"""Ustalenie skanu: jeden problem albo potwierdzenie, z tekstem PL i EN."""

from dataclasses import dataclass, field

HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"
OK = "ok"

SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3, OK: 4}


@dataclass
class Finding:
    check: str
    severity: str
    title: dict
    fix: dict = field(default_factory=lambda: {"pl": "", "en": ""})
    evidence: str = ""

    @property
    def is_problem(self) -> bool:
        return self.severity in (HIGH, MEDIUM, LOW)


def finding(check, severity, title_pl, title_en, fix_pl="", fix_en="", evidence=""):
    return Finding(check, severity, {"pl": title_pl, "en": title_en},
                   {"pl": fix_pl, "en": fix_en}, evidence)
