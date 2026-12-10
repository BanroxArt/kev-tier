from __future__ import annotations

import csv
import datetime as dt
import io
import json
from pathlib import Path

from kevtier import diff, inventory, report
from kevtier.assess import Assessor
from kevtier.kev import KevCatalog
from kevtier.vulnrichment import Vulnrichment

DATA = Path(__file__).parent / "data"
AS_OF = dt.date(2026, 12, 10)


def _run(kev_old: KevCatalog, kev_new: KevCatalog, vr: Vulnrichment) -> list[diff.Change]:
    old = Assessor(kev_old, vr).assess_all(inventory.load(DATA / "inventory-2026-12-09.csv").findings, AS_OF)
    new = Assessor(kev_new, vr).assess_all(inventory.load(DATA / "inventory-2026-12-10.csv").findings, AS_OF)
    return diff.compare(old, new)


def test_rule_e_both_directions(kev_old: KevCatalog, kev_new: KevCatalog, vr: Vulnrichment) -> None:
    changes = {(c.asset_id, c.cve): c for c in _run(kev_old, kev_new, vr)}
    teamcity = changes[("build-ci-01", "CVE-2026-136858")]
    assert teamcity.kind == "shortened"
    assert any(r.startswith("in the KEV: no -> yes") for r in teamcity.reasons)
    assert "Table 1 row 13 (60 days) -> row 9 (3 days & forensic triage)" in teamcity.reasons
    kernel = changes[("k8s-node-12", "CVE-2026-52910")]
    assert kernel.kind == "lengthened"
    assert kernel.reasons[0] == "publicly exposed: yes -> no (inventory)"
    assert kernel.old is not None and kernel.new is not None
    assert (kernel.old.due, kernel.new.due) == (dt.date(2026, 12, 12), dt.date(2026, 12, 23))
    assert changes[("edge-apm-02", "CVE-2026-145717")].kind == "new_finding"
    assert changes[("app-srv-07", "CVE-2026-142748")].kind == "gone"
    assert changes[("edge-apm-01", "CVE-2026-145717")].kind == "unchanged"
    assert changes[("vpn-fw-01", "CVE-2026-0342")].kind == "shortened"


def test_upgrade_date_change_is_explained(kev_new: KevCatalog) -> None:
    f1 = inventory.from_rows(
        [
            (
                "a:2",
                {
                    "asset_id": "x",
                    "cve": "CVE-2024-6387",
                    "first_detected": "2026-11-02",
                    "publicly_exposed": "no",
                    "automatable": "no",
                    "technical_impact": "total",
                    "next_upgrade": "2027-03-15",
                },
            )
        ]
    ).findings
    f2 = inventory.from_rows(
        [
            (
                "b:2",
                {
                    "asset_id": "x",
                    "cve": "CVE-2024-6387",
                    "first_detected": "2026-11-02",
                    "publicly_exposed": "no",
                    "automatable": "no",
                    "technical_impact": "total",
                    "next_upgrade": "2027-01-15",
                },
            )
        ]
    ).findings
    s = Assessor(kev_new)
    (c,) = diff.compare(s.assess_all(f1, AS_OF), s.assess_all(f2, AS_OF))
    assert c.kind == "shortened"
    assert c.reasons == ["next upgrade date 2027-03-15 -> 2027-01-15"]


def test_kev_delta(kev_old: KevCatalog, kev_new: KevCatalog) -> None:
    d = diff.kev_delta(kev_old, kev_new)
    assert [a["cve"] for a in d["added"]] == ["CVE-2026-0342", "CVE-2026-136858", "CVE-2026-147577"]
    assert d["removed"] == [] and d["date_added_changed"] == []
    back = diff.kev_delta(kev_new, kev_old)
    assert len(back["removed"]) == 3


def test_diff_markdown(kev_old: KevCatalog, kev_new: KevCatalog, vr: Vulnrichment) -> None:
    md = diff.to_markdown(_run(kev_old, kev_new, vr), diff.kev_delta(kev_old, kev_new), AS_OF)
    assert "## Deadline moved in (2)" in md and "## Deadline moved out (1)" in md
    assert "6 findings unchanged." in md


def test_csv_report(kev_new: KevCatalog, vr: Vulnrichment) -> None:
    inv = inventory.load(DATA / "inventory-2026-12-10.csv")
    items = Assessor(kev_new, vr).assess_all(inv.findings, AS_OF)
    rows = list(csv.DictReader(io.StringIO(report.to_csv(items))))
    assert tuple(rows[0].keys()) == report.CSV_COLUMNS
    assert len(rows) == 10
    assert rows[0]["status"] == "overdue"
    apm = next(r for r in rows if r["asset_id"] == "edge-apm-01")
    assert (
        apm["tier"] == "3 days & forensic triage" and apm["due"] == "2026-12-12" and apm["days_left"] == "2"
    )
    assert apm["kev_catalog_due_date"] == "2026-12-12" and apm["kev_vendor"] == "F5"


def test_json_report(kev_new: KevCatalog, vr: Vulnrichment) -> None:
    inv = inventory.load(DATA / "inventory-2026-12-10.csv")
    items = Assessor(kev_new, vr).assess_all(inv.findings, AS_OF)
    doc = json.loads(report.to_json(items, inv.rejections, {"as_of": AS_OF.isoformat()}))
    assert doc["summary"]["findings"] == 10
    assert doc["summary"]["forensic_triage"] == 5
    assert len(doc["forensic_triage_steps"]) == 6
    f = doc["findings"][0]
    assert set(f["decisions"]) == {"publicly_exposed", "in_kev", "automatable", "technical_impact"}
    assert f["schema_total_length"] in {
        "3 Days & Forensic Triage",
        "3 Days",
        "14 Days",
        "60 Days",
        "Fix on System Upgrade",
    }
    no_triage = json.loads(report.to_json(items, inv.rejections, {}, include_triage=False))
    assert "forensic_triage_steps" not in no_triage


def test_markdown_escapes_pipes(kev_new: KevCatalog) -> None:
    inv = inventory.from_rows(
        [
            (
                "m:2",
                {
                    "asset_id": "odd|name",
                    "cve": "CVE-2026-0342",
                    "first_detected": "2026-12-10",
                    "publicly_exposed": "yes",
                },
            )
        ]
    )
    items = Assessor(kev_new).assess_all(inv.findings, AS_OF)
    md = report.to_markdown(
        items,
        [inventory.Rejection("m:3", "bad | row")],
        {
            "as_of": "2026-12-10",
            "kev_catalog_version": "t",
            "unknown_policy": "conservative",
            "clock": "earliest",
        },
    )
    assert "odd\\|name" in md and "bad \\| row" in md
    assert "yes?" in md and "## Forensic triage" in md
