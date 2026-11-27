from dataclasses import dataclass, field


@dataclass
class Check:
    name: str
    status: str
    detail: str
    weight: float
    points: float = 0.0


@dataclass
class SiteAudit:
    initial_url: str
    final_url: str = ""
    status_code: int | None = None
    redirects: list[dict[str, str | int]] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    cookies: list[dict[str, object]] = field(default_factory=list)
    disclosures: dict[str, dict[str, str | bool]] = field(default_factory=dict)
    tls: dict[str, object] | None = None
    error: str = ""
    score: float | None = None