from dataclasses import dataclass
from enum import Enum


@dataclass
class Alert:
    name: str
    risk: str
    confidence: str
    url: str
    param: str
    evidence: str
    description: str
    solution: str


class Verdict(Enum):
    CONFIRMED = "confirmed"
    REAL_RISK = "real_risk"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    UNDETERMINED = "undetermined"


@dataclass
class AnalyzedAlert:
    alert: Alert
    verdict: Verdict
    reasoning: str
    fix_suggestion: str
