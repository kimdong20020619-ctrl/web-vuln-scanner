import json
from dataclasses import asdict

from webscan.models import Alert, AnalyzedAlert, Verdict


def save_alerts(alerts: list[Alert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in alerts], f, ensure_ascii=False, indent=2)


def load_alerts(path: str) -> list[Alert]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [Alert(**d) for d in data]


def save_analyzed(results: list[AnalyzedAlert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(
            [
                {
                    "alert": asdict(r.alert),
                    "verdict": r.verdict.value,
                    "reasoning": r.reasoning,
                    "fix_suggestion": r.fix_suggestion,
                }
                for r in results
            ],
            f,
            ensure_ascii=False,
            indent=2,
        )


def load_analyzed(path: str) -> list[AnalyzedAlert]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [
        AnalyzedAlert(
            alert=Alert(**d["alert"]),
            verdict=Verdict(d["verdict"]),
            reasoning=d["reasoning"],
            fix_suggestion=d["fix_suggestion"],
        )
        for d in data
    ]
