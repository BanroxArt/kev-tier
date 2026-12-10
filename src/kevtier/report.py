"""Work-queue writers: CSV, JSON and Markdown."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from collections.abc import Sequence
from typing import Any

from . import triage
from .assess import Assessment, Value
from .diff import Change
from .inventory import Rejection

CSV_COLUMNS = (
    "status",
    "due",
    "days_left",
    "tier",
    "forensic_triage",
    "table1_row",
    "asset_id",
    "cve",
    "publicly_exposed",
    "publicly_exposed_source",
    "in_kev",
    "in_kev_source",
    "automatable",
    "automatable_source",
    "technical_impact",
    "technical_impact_source",
    "clock_start",
    "clock_basis",
    "kev_catalog_due_date",
    "kev_vendor",
    "kev_product",
    "flags",
    "notes",
)


def _csv_row(a: Assessment) -> dict[str, Any]:
    k = a.kev
    return {
        "status": a.status,
        "due": a.due.isoformat() if a.due else "",
        "days_left": "" if a.days_left is None else a.days_left,
        "tier": a.tier.value,
        "forensic_triage": "yes" if a.forensic_triage else "no",
        "table1_row": a.row,
        "asset_id": a.asset_id,
        "cve": a.cve,
        "publicly_exposed": a.publicly_exposed.show(),
        "publicly_exposed_source": a.publicly_exposed.source,
        "in_kev": a.in_kev.show(),
        "in_kev_source": a.in_kev.source,
        "automatable": a.automatable.show(),
        "automatable_source": a.automatable.source,
        "technical_impact": a.technical_impact.show(),
        "technical_impact_source": a.technical_impact.source,
        "clock_start": a.clock_start.isoformat(),
        "clock_basis": a.clock_basis,
        "kev_catalog_due_date": k.due_date.isoformat() if k and k.due_date else "",
        "kev_vendor": k.vendor if k else "",
        "kev_product": k.product if k else "",
        "flags": ";".join(a.flags),
        "notes": "; ".join(a.notes),
    }


def to_csv(items: Sequence[Assessment]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for a in items:
        w.writerow(_csv_row(a))
    return buf.getvalue()


def to_json(
    items: Sequence[Assessment],
    rejections: Sequence[Rejection],
    meta: dict[str, Any],
    include_triage: bool = True,
) -> str:
    doc: dict[str, Any] = {
        **meta,
        "summary": summary(items, rejections),
        "findings": [a.to_json() for a in items],
        "rejected_rows": [{"where": r.where, "reason": r.reason} for r in rejections],
    }
    if include_triage and any(a.forensic_triage for a in items):
        doc["forensic_triage_steps"] = triage.as_json()
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def summary(items: Sequence[Assessment], rejections: Sequence[Rejection]) -> dict[str, Any]:
    return {
        "findings": len(items),
        "by_status": dict(Counter(a.status for a in items)),
        "by_tier": dict(Counter(a.tier.value for a in items)),
        "forensic_triage": sum(a.forensic_triage for a in items),
        "with_unknowns": sum(
            any(v.unknown for v in (a.publicly_exposed, a.automatable, a.technical_impact)) for a in items
        ),
        "rejected_rows": len(rejections),
    }


def _mark(v: Value) -> str:
    return v.show() + ("?" if v.unknown else "")


def _md_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(
    items: Sequence[Assessment],
    rejections: Sequence[Rejection],
    meta: dict[str, Any],
    include_triage: bool = True,
) -> str:
    s = summary(items, rejections)
    out = [
        "# BOD 26-04 work queue",
        "",
        f"As of {meta['as_of']}. KEV catalog {meta['kev_catalog_version']}. "
        f"Unknown values: {meta['unknown_policy']} policy. Clock: {meta['clock']}.",
        "",
        f"{s['findings']} findings: "
        + ", ".join(f"{n} {k}" for k, n in sorted(s["by_status"].items()))
        + f". {s['forensic_triage']} need forensic triage. "
        + f"{s['with_unknowns']} rest on at least one unknown value."
        + (f" {len(rejections)} input rows rejected." if rejections else ""),
        "",
        "| Status | Due | Days left | Tier | Row | Asset | CVE | Exp | KEV | Auto | Impact | Flags |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for a in items:
        out.append(
            "| "
            + " | ".join(
                _md_cell(x)
                for x in (
                    a.status,
                    a.due.isoformat() if a.due else "next upgrade",
                    "" if a.days_left is None else str(a.days_left),
                    a.tier.value,
                    str(a.row),
                    a.asset_id,
                    a.cve,
                    _mark(a.publicly_exposed),
                    _mark(a.in_kev),
                    _mark(a.automatable),
                    _mark(a.technical_impact),
                    ", ".join(a.flags),
                )
            )
            + " |"
        )
    out += ["", "A `?` after a value means nobody supplied it and the policy above chose it."]
    if rejections:
        out += ["", "## Rejected rows", ""]
        out += [f"- {_md_cell(r.where)}: {_md_cell(r.reason)}" for r in rejections]
    if include_triage and any(a.forensic_triage for a in items):
        out += ["", "## Forensic triage", "", "```", triage.as_text(), "```"]
    return "\n".join(out) + "\n"


def diff_csv(changes: Sequence[Change]) -> str:
    buf = io.StringIO()
    cols = ("change", "asset_id", "cve", "old_tier", "old_due", "new_tier", "new_due", "reasons")
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    w.writeheader()
    for c in changes:
        w.writerow(
            {
                "change": c.kind,
                "asset_id": c.asset_id,
                "cve": c.cve,
                "old_tier": c.old.tier.value if c.old else "",
                "old_due": c.old.due.isoformat() if c.old and c.old.due else "",
                "new_tier": c.new.tier.value if c.new else "",
                "new_due": c.new.due.isoformat() if c.new and c.new.due else "",
                "reasons": "; ".join(c.reasons),
            }
        )
    return buf.getvalue()
