"""BOD 26-04 Appendix A, Table 1: Remediation Timelines.

CISA publishes Table 1 only as an image. The 16 rows below were transcribed from
``BOD_26-04_Table_1_Remediation_Timelines_0.png`` (the 1530x886 original) and
checked leaf by leaf against the decision-tree figure the directive says is
equivalent (``BOD_26-04_Graphic_Remediation_Timelines.png``). Row numbers and
column order follow the image: Publicly Exposed, In the KEV, Automatable by
Adversary, Technical Impact.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass


class Tier(enum.Enum):
    """The five outcomes in Table 1, ordered from most to least urgent."""

    DAYS_3_TRIAGE = "3 days & forensic triage"
    DAYS_3 = "3 days"
    DAYS_14 = "14 days"
    DAYS_60 = "60 days"
    UPGRADE = "Fix on system upgrade"

    @property
    def days(self) -> int | None:
        """Calendar days from clock start, or None for fix-on-upgrade."""
        return _DAYS[self]

    @property
    def rank(self) -> int:
        """0 is most urgent. Used for ordering, never for date arithmetic."""
        return _RANK[self]

    @property
    def forensic_triage(self) -> bool:
        return self is Tier.DAYS_3_TRIAGE

    @property
    def schema_label(self) -> str:
        """Spelling used by the BOD 26-04 standardized data schema (remediation_timeline.total_length)."""
        return _SCHEMA_LABEL[self]


_DAYS: dict[Tier, int | None] = {
    Tier.DAYS_3_TRIAGE: 3,
    Tier.DAYS_3: 3,
    Tier.DAYS_14: 14,
    Tier.DAYS_60: 60,
    Tier.UPGRADE: None,
}
_RANK: dict[Tier, int] = {t: i for i, t in enumerate(Tier)}
_SCHEMA_LABEL: dict[Tier, str] = {
    Tier.DAYS_3_TRIAGE: "3 Days & Forensic Triage",
    Tier.DAYS_3: "3 Days",
    Tier.DAYS_14: "14 Days",
    Tier.DAYS_60: "60 Days",
    Tier.UPGRADE: "Fix on System Upgrade",
}


class Impact(enum.Enum):
    TOTAL = "total"
    PARTIAL = "partial"


@dataclass(frozen=True, order=True)
class Decision:
    """One combination of the four Table 1 decision points."""

    publicly_exposed: bool
    in_kev: bool
    automatable: bool
    technical_impact: Impact

    def key(self) -> tuple[bool, bool, bool, Impact]:
        return (self.publicly_exposed, self.in_kev, self.automatable, self.technical_impact)


Y, N = True, False
T, P = Impact.TOTAL, Impact.PARTIAL

# (row, publicly exposed, in the KEV, automatable, technical impact, timeline)
ROWS: tuple[tuple[int, bool, bool, bool, Impact, Tier], ...] = (
    (1, Y, Y, Y, T, Tier.DAYS_3_TRIAGE),
    (2, Y, Y, Y, P, Tier.DAYS_3),
    (3, Y, Y, N, T, Tier.DAYS_3_TRIAGE),
    (4, Y, Y, N, P, Tier.DAYS_14),
    (5, Y, N, Y, T, Tier.DAYS_3),
    (6, Y, N, Y, P, Tier.DAYS_14),
    (7, Y, N, N, T, Tier.DAYS_14),
    (8, Y, N, N, P, Tier.DAYS_60),
    (9, N, Y, Y, T, Tier.DAYS_3_TRIAGE),
    (10, N, Y, Y, P, Tier.DAYS_14),
    (11, N, Y, N, T, Tier.DAYS_14),
    (12, N, Y, N, P, Tier.DAYS_14),
    (13, N, N, Y, T, Tier.DAYS_60),
    (14, N, N, Y, P, Tier.DAYS_60),
    (15, N, N, N, T, Tier.UPGRADE),
    (16, N, N, N, P, Tier.UPGRADE),
)

_LOOKUP: dict[tuple[bool, bool, bool, Impact], tuple[int, Tier]] = {
    (e, k, a, ti): (row, tier) for row, e, k, a, ti, tier in ROWS
}


def lookup(d: Decision) -> tuple[int, Tier]:
    """Return (Table 1 row number, tier) for a fully known decision."""
    return _LOOKUP[d.key()]


def tier_for(d: Decision) -> Tier:
    return lookup(d)[1]
