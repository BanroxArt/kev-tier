"""Compare two runs: old KEV catalog and inventory against new ones.

The directive says timelines are dynamic: removing internet exposure moves the
deadline out, and a CVE newly added to the KEV moves it in. This module shows,
per finding, which way the deadline moved and which decision point or date
moved it.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .assess import Assessment, Value
from .kev import KevCatalog


@dataclass
class Change:
    asset_id: str
    cve: str
    kind: str  # shortened, lengthened, unchanged, new_finding, gone
    old: Assessment | None
    new: Assessment | None
    reasons: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        def side(a: Assessment | None) -> dict[str, Any] | None:
            if a is None:
                return None
            return {
                "tier": a.tier.value,
                "table1_row": a.row,
                "clock_start": a.clock_start.isoformat(),
                "due": a.due.isoformat() if a.due else None,
                "status": a.status,
            }

        return {
            "asset_id": self.asset_id,
            "cve": self.cve,
            "change": self.kind,
            "old": side(self.old),
            "new": side(self.new),
            "reasons": self.reasons,
        }


def _deadline(a: Assessment) -> tuple[dt.date, int]:
    # Fix-on-upgrade with no upgrade date sorts after every dated deadline.
    return (a.due or dt.date.max, a.tier.rank)


def _point(name: str, old: Value, new: Value) -> str | None:
    if old.value == new.value and old.unknown == new.unknown:
        return None
    if old.value == new.value:
        return f"{name}: still {new.show()}, source now {new.source}"
    return f"{name}: {old.show()} -> {new.show()} ({new.source})"


def compare(old: list[Assessment], new: list[Assessment]) -> list[Change]:
    o = {(a.asset_id, a.cve): a for a in old}
    n = {(a.asset_id, a.cve): a for a in new}
    out: list[Change] = []
    for key in sorted(o.keys() | n.keys()):
        a, b = o.get(key), n.get(key)
        if a is None and b is not None:
            out.append(
                Change(*key, "new_finding", None, b, [f"first seen in the new inventory ({b.tier.value})"])
            )
            continue
        if b is None and a is not None:
            out.append(
                Change(
                    *key,
                    "gone",
                    a,
                    None,
                    ["not in the new inventory (remediated, decommissioned or not scanned)"],
                )
            )
            continue
        assert a is not None and b is not None
        reasons = [
            r
            for r in (
                _point("publicly exposed", a.publicly_exposed, b.publicly_exposed),
                _point("in the KEV", a.in_kev, b.in_kev),
                _point("automatable", a.automatable, b.automatable),
                _point("technical impact", a.technical_impact, b.technical_impact),
            )
            if r
        ]
        if a.tier is not b.tier:
            reasons.append(f"Table 1 row {a.row} ({a.tier.value}) -> row {b.row} ({b.tier.value})")
        if a.clock_start != b.clock_start:
            reasons.append(
                f"clock start {a.clock_start.isoformat()} -> {b.clock_start.isoformat()} ({b.clock_basis})"
            )
        if a.due != b.due and a.tier is b.tier and a.clock_start == b.clock_start:
            reasons.append(f"next upgrade date {_d(a.due)} -> {_d(b.due)}")
        da, db = _deadline(a), _deadline(b)
        kind = "shortened" if db < da else "lengthened" if db > da else "unchanged"
        out.append(Change(*key, kind, a, b, reasons))
    order = {"shortened": 0, "new_finding": 1, "lengthened": 2, "gone": 3, "unchanged": 4}
    out.sort(
        key=lambda c: (order[c.kind], c.new.due if c.new and c.new.due else dt.date.max, c.asset_id, c.cve)
    )
    return out


def _d(d: dt.date | None) -> str:
    return d.isoformat() if d else "none"


def kev_delta(old: KevCatalog, new: KevCatalog) -> dict[str, Any]:
    added = sorted(new.entries.keys() - old.entries.keys())
    removed = sorted(old.entries.keys() - new.entries.keys())
    redated = sorted(
        c
        for c in old.entries.keys() & new.entries.keys()
        if old.entries[c].date_added != new.entries[c].date_added
    )
    return {
        "old_version": old.version,
        "new_version": new.version,
        "added": [{"cve": c, "date_added": new.entries[c].date_added.isoformat()} for c in added],
        "removed": removed,
        "date_added_changed": [
            {
                "cve": c,
                "old": old.entries[c].date_added.isoformat(),
                "new": new.entries[c].date_added.isoformat(),
            }
            for c in redated
        ],
    }


def to_markdown(changes: list[Change], delta: dict[str, Any], as_of: dt.date) -> str:
    out = [
        "# BOD 26-04 timeline changes",
        "",
        f"As of {as_of.isoformat()}. KEV {delta['old_version']} -> {delta['new_version']}: "
        f"{len(delta['added'])} added, {len(delta['removed'])} removed.",
        "",
    ]
    for kind, title in (
        ("shortened", "Deadline moved in"),
        ("new_finding", "New findings"),
        ("lengthened", "Deadline moved out"),
        ("gone", "No longer reported"),
    ):
        rows = [c for c in changes if c.kind == kind]
        if not rows:
            continue
        out += [f"## {title} ({len(rows)})", ""]
        for c in rows:
            due_old = _d(c.old.due) if c.old else "-"
            due_new = _d(c.new.due) if c.new else "-"
            out.append(f"- {c.asset_id} {c.cve}: due {due_old} -> {due_new}")
            out += [f"  - {r}" for r in c.reasons]
        out.append("")
    unchanged = sum(c.kind == "unchanged" for c in changes)
    out.append(f"{unchanged} findings unchanged.")
    return "\n".join(out) + "\n"
