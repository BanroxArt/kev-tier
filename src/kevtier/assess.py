"""Turn findings into Table 1 tiers, clock starts and due dates.

Each decision point carries where its value came from. A value nobody supplied
is resolved by a stated policy and flagged; it is never silently defaulted.

Policies for unknown values:

``conservative`` (default)
    Unknown exposure is Yes, unknown Automatable is Yes, unknown Technical
    Impact is Total. Every unknown can only shorten the timeline.

``cisa``
    What the Implementation Guidance says CISA itself does when data is
    missing. Exposure: a publicly routable IP, or an asset type of network,
    means Yes; otherwise No. (CISA's third step, its own view of whether the
    software is generally public-facing, cannot be reproduced offline, so a
    KEV-listed CVE with unknown exposure stays Yes.) Automatable and Technical
    Impact for a CVE not in the KEV: No and Total. For a KEV-listed CVE CISA
    says it always publishes Vulnrichment data, so a gap there means the local
    copy is stale; it is resolved conservatively and flagged.
"""

from __future__ import annotations

import datetime as dt
import enum
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .inventory import Finding
from .kev import KevCatalog, KevEntry
from .table import Decision, Impact, Tier, lookup
from .vulnrichment import Vulnrichment

# KEV entries added before the directive carry BOD 22-01 era dueDate and forensicTriage values.
BOD_26_04_ISSUED = dt.date(2026, 6, 10)


class Unknown(enum.Enum):
    CONSERVATIVE = "conservative"
    CISA = "cisa"


class Clock(enum.Enum):
    """Which date starts the clock when a finding has both a KEV date and a detection date.

    EARLIEST follows the directive text: the timeline begins at whichever event
    occurs first. LATEST follows the standardized data schema's
    remediation_days reporting metric definition (the more recent of the two), offered for
    reconciling with dashboards that compute it that way.
    """

    EARLIEST = "earliest"
    LATEST = "latest"


@dataclass(frozen=True)
class Value:
    value: Any
    source: str
    unknown: bool = False

    def show(self) -> str:
        return _show(self.value)


@dataclass
class Assessment:
    asset_id: str
    cve: str
    publicly_exposed: Value
    in_kev: Value
    automatable: Value
    technical_impact: Value
    row: int
    tier: Tier
    clock_start: dt.date
    clock_basis: str
    due: dt.date | None
    as_of: dt.date
    kev: KevEntry | None
    flags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    where: list[str] = field(default_factory=list)

    @property
    def forensic_triage(self) -> bool:
        return self.tier.forensic_triage

    @property
    def days_left(self) -> int | None:
        return None if self.due is None else (self.due - self.as_of).days

    @property
    def status(self) -> str:
        """overdue, due_today, open, or upgrade (fix on upgrade with no upgrade date given)."""
        left = self.days_left
        if left is None:
            return "upgrade"
        if left < 0:
            return "overdue"
        if left == 0:
            return "due_today"
        return "open"

    @property
    def decision(self) -> Decision:
        return Decision(
            self.publicly_exposed.value,
            self.in_kev.value,
            self.automatable.value,
            self.technical_impact.value,
        )

    def sort_key(self) -> tuple[int, dt.date, int, str, str]:
        order = {"overdue": 0, "due_today": 1, "open": 2, "upgrade": 3}[self.status]
        return (order, self.due or dt.date.max, self.tier.rank, self.asset_id, self.cve)

    def to_json(self) -> dict[str, Any]:
        k = self.kev
        return {
            "asset_id": self.asset_id,
            "cve": self.cve,
            "decisions": {
                name: {"value": v.show(), "source": v.source, "unknown": v.unknown}
                for name, v in (
                    ("publicly_exposed", self.publicly_exposed),
                    ("in_kev", self.in_kev),
                    ("automatable", self.automatable),
                    ("technical_impact", self.technical_impact),
                )
            },
            "table1_row": self.row,
            "tier": self.tier.value,
            "schema_total_length": self.tier.schema_label,
            "calendar_days": self.tier.days,
            "forensic_triage": self.forensic_triage,
            "clock_start": self.clock_start.isoformat(),
            "clock_basis": self.clock_basis,
            "due": self.due.isoformat() if self.due else None,
            "as_of": self.as_of.isoformat(),
            "days_left": self.days_left,
            "status": self.status,
            "kev": None
            if k is None
            else {
                "date_added": k.date_added.isoformat(),
                "catalog_due_date": k.due_date.isoformat() if k.due_date else None,
                "catalog_forensic_triage": k.forensic_triage,
                "vendor": k.vendor,
                "product": k.product,
                "name": k.name,
                "ransomware": k.ransomware,
                "notes": k.notes,
            },
            "flags": self.flags,
            "notes": self.notes,
            "rows": self.where,
        }


def _publicly_routable(ip: str) -> bool | None:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_global
    except ValueError:
        return None


class Assessor:
    def __init__(
        self,
        kev: KevCatalog,
        vulnrichment: Vulnrichment | None = None,
        unknown: Unknown = Unknown.CONSERVATIVE,
        clock: Clock = Clock.EARLIEST,
    ) -> None:
        self.kev = kev
        self.vr = vulnrichment or Vulnrichment.empty()
        self.unknown = unknown
        self.clock = clock

    def assess_all(self, findings: Iterable[Finding], as_of: dt.date) -> list[Assessment]:
        return sorted((self.assess(f, as_of) for f in findings), key=Assessment.sort_key)

    def assess(self, f: Finding, as_of: dt.date) -> Assessment:
        flags: list[str] = []
        notes = list(f.notes)
        entry = self.kev.get(f.cve)
        if entry is not None:
            in_kev = Value(True, f"KEV {self.kev.version}: listed, dateAdded {entry.date_added.isoformat()}")
        else:
            in_kev = Value(False, f"KEV {self.kev.version}: not listed")

        exposed = self._exposure(f, entry is not None, flags)
        ssvc = self.vr.get(f.cve)
        auto = self._ssvc_point(
            "automatable",
            f.automatable,
            ssvc.automatable if ssvc else None,
            ssvc.describe() if ssvc else "",
            entry is not None,
            True,
            False,
            flags,
        )
        impact = self._ssvc_point(
            "technical_impact",
            f.technical_impact,
            ssvc.technical_impact if ssvc else None,
            ssvc.describe() if ssvc else "",
            entry is not None,
            Impact.TOTAL,
            Impact.TOTAL,
            flags,
        )

        decision = Decision(exposed.value, in_kev.value, auto.value, impact.value)
        row, tier = lookup(decision)

        if entry is None:
            start, basis = f.first_detected, "first_detected"
        else:
            pick = min if self.clock is Clock.EARLIEST else max
            start = pick(f.first_detected, entry.date_added)
            if f.first_detected == entry.date_added:
                basis = "first_detected = kev_date_added"
            else:
                basis = "first_detected" if start == f.first_detected else "kev_date_added"
            if self.clock is Clock.LATEST:
                flags.append("clock_latest_mode")

        days = tier.days
        if days is not None:
            due: dt.date | None = start + dt.timedelta(days=days)
        else:
            due = f.next_upgrade
            if due is None:
                flags.append("upgrade_date_unknown")
        if f.first_detected > as_of:
            flags.append("detected_after_as_of")
        if f.next_upgrade is not None and days is not None:
            notes.append("next_upgrade ignored: this tier has a fixed calendar deadline")
        if entry is not None and due is not None and due < entry.date_added:
            flags.append("due_before_kev_addition")
            notes.append(
                f"detected {f.first_detected.isoformat()}, before the KEV listing on "
                f"{entry.date_added.isoformat()}; with the earliest-event clock the deadline had passed "
                "before the CVE was listed"
            )
        if (
            entry is not None
            and entry.date_added >= BOD_26_04_ISSUED
            and entry.forensic_triage is not None
            and entry.forensic_triage != tier.forensic_triage
        ):
            flags.append("kev_triage_differs")
            notes.append(
                "KEV entry says forensicTriage "
                + ("Yes" if entry.forensic_triage else "No")
                + "; CISA computes that per CVE, Table 1 here is computed per asset"
            )
        return Assessment(
            asset_id=f.asset_id,
            cve=f.cve,
            publicly_exposed=exposed,
            in_kev=in_kev,
            automatable=auto,
            technical_impact=impact,
            row=row,
            tier=tier,
            clock_start=start,
            clock_basis=basis,
            due=due,
            as_of=as_of,
            kev=entry,
            flags=flags,
            notes=notes,
            where=list(f.where),
        )

    def _exposure(self, f: Finding, in_kev: bool, flags: list[str]) -> Value:
        if f.publicly_exposed is not None:
            src = (
                "inventory" if len(f.where) == 1 else f"inventory ({len(f.where)} rows merged, any yes wins)"
            )
            return Value(f.publicly_exposed, src)
        flags.append("exposure_unknown")
        if self.unknown is Unknown.CONSERVATIVE:
            return Value(True, "unknown; conservative policy treats it as yes", True)
        if f.ip and _publicly_routable(f.ip):
            return Value(True, f"unknown; cisa policy: {f.ip} is publicly routable", True)
        if "network" in f.asset_type.lower():
            return Value(True, f"unknown; cisa policy: asset type {f.asset_type!r} is network", True)
        if in_kev:
            return Value(
                True,
                "unknown; cisa policy cannot check CISA's public-facing view of KEV software offline, so yes",
                True,
            )
        return Value(False, "unknown; cisa policy: no routable IP or network asset type, so internal", True)

    def _ssvc_point(
        self,
        name: str,
        override: Any,
        published: Any,
        published_src: str,
        in_kev: bool,
        conservative: Any,
        cisa_default: Any,
        flags: list[str],
    ) -> Value:
        if override is not None:
            if published is not None and published != override:
                flags.append(f"{name}_override_differs")
                return Value(override, f"inventory override (CISA ADP says {_show(published)})")
            return Value(override, "inventory override")
        if published is not None:
            return Value(published, published_src)
        flags.append(f"{name}_unknown")
        if in_kev:
            if "kev_without_vulnrichment" not in flags:
                flags.append("kev_without_vulnrichment")
            return Value(
                conservative,
                "unknown; KEV-listed CVE with no Vulnrichment record loaded (local copy stale?), "
                f"treated as {_show(conservative)}",
                True,
            )
        if self.unknown is Unknown.CONSERVATIVE:
            return Value(
                conservative, f"unknown; conservative policy treats it as {_show(conservative)}", True
            )
        return Value(
            cisa_default,
            f"unknown; cisa policy for a non-KEV CVE without metadata: {_show(cisa_default)}",
            True,
        )


def _show(v: Any) -> str:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, Impact):
        return v.value
    return str(v)
