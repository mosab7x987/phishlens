"""Core data types: evidence, reports, verdict bands, exit codes."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Evidence:
    """One scored signal. ``points`` is its contribution before capping."""

    code: str
    points: int
    title: str
    detail: str
    category: str = "general"

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "points": self.points,
            "title": self.title,
            "detail": self.detail,
            "category": self.category,
        }


# (minimum score, verdict key, English label, Arabic label, exit code, action)
BANDS = (
    (90, "critical", "CRITICAL RISK", "خطر حرج", 4,
     "Treat as phishing. Do not open it, do not reply, do not enter anything."),
    (70, "high", "HIGH RISK", "خطر عالٍ", 3,
     "Do not enter credentials, codes, or payment details. Reach the real "
     "service through its official app or a domain you type yourself."),
    (40, "suspicious", "SUSPICIOUS", "مشبوه", 2,
     "Strong phishing signals. Verify through an independent, official "
     "channel before trusting it."),
    (20, "caution", "CAUTION", "حذر", 1,
     "Some risk signals. Check the sender and the real destination before "
     "acting on it."),
    (0, "low", "LOW RISK", "خطر منخفض", 0,
     "No strong phishing signals found by these heuristics. That is not a "
     "guarantee of safety."),
)


def band_for(score: int) -> tuple:
    for band in BANDS:
        if score >= band[0]:
            return band
    return BANDS[-1]  # pragma: no cover - BANDS ends at 0


@dataclass
class Report:
    """Result of analyzing one URL or one message."""

    kind: str  # "url" or "text"
    target: str
    evidence: list[Evidence] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    urls: list["Report"] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, min(100, sum(item.points for item in self.evidence)))

    @property
    def verdict(self) -> str:
        return band_for(self.score)[1]

    @property
    def verdict_label(self) -> str:
        return band_for(self.score)[2]

    @property
    def verdict_label_ar(self) -> str:
        return band_for(self.score)[3]

    @property
    def exit_code(self) -> int:
        return band_for(self.score)[4]

    @property
    def action(self) -> str:
        return band_for(self.score)[5]

    def sorted_evidence(self) -> list[Evidence]:
        return sorted(self.evidence, key=lambda item: (-item.points, item.code))

    def to_dict(self) -> dict:
        data = {
            "kind": self.kind,
            "target": self.target,
            "score": self.score,
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "verdict_label_ar": self.verdict_label_ar,
            "exit_code": self.exit_code,
            "action": self.action,
            "evidence": [item.to_dict() for item in self.sorted_evidence()],
            "notes": list(self.notes),
            "details": dict(self.details),
        }
        if self.urls:
            data["urls"] = [url.to_dict() for url in self.urls]
        return data
