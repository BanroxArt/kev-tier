from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from kevtier import inventory
from kevtier.dates import parse_date
from kevtier.errors import InputError
from kevtier.table import Impact

DATA = Path(__file__).parent / "data"
HEADER = "asset_id,cve,first_detected,publicly_exposed,automatable,technical_impact,next_upgrade\n"


def _csv(tmp_path: Path, body: str, header: str = HEADER, name: str = "inv.csv") -> inventory.Inventory:
    p = tmp_path / name
    p.write_text(header + body, encoding="utf-8")
    return inventory.load(p)


def test_fixture_loads() -> None:
    inv = inventory.load(DATA / "inventory-2026-12-10.csv")
    assert len(inv.findings) == 10 and not inv.rejections
    f = inv.by_key()[("bastion-02", "CVE-2024-6387")]
    assert f.next_upgrade == dt.date(2027, 3, 15)
    assert f.automatable is False and f.technical_impact is Impact.TOTAL
    dev = inv.by_key()[("dev-vm-44", "CVE-2024-3094")]
    assert dev.publicly_exposed is None and dev.ip == "192.0.2.10"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("yes", True),
        ("YES", True),
        ("true", True),
        ("1", True),
        ("public", True),
        ("no", False),
        ("internal", False),
        ("0", False),
        ("", None),
        ("unknown", None),
        ("N/A", None),
        (None, None),
        (True, True),
        (0, False),
    ],
)
def test_parse_bool(value: object, expected: bool | None) -> None:
    assert inventory.parse_bool(value) is expected


@pytest.mark.parametrize("value", ["maybe", "2", 7, "yess"])
def test_parse_bool_rejects(value: object) -> None:
    with pytest.raises(ValueError):
        inventory.parse_bool(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Total", Impact.TOTAL), ("total control", Impact.TOTAL), ("PARTIAL", Impact.PARTIAL), ("", None)],
)
def test_parse_impact(value: str, expected: Impact | None) -> None:
    assert inventory.parse_impact(value) is expected


def test_rejections_carry_file_and_line(tmp_path: Path) -> None:
    inv = _csv(
        tmp_path,
        "a1,CVE-2026-0342,2026-12-01,yes,,,\n"
        "a2,not-a-cve,2026-12-01,yes,,,\n"
        "a3,CVE-2026-0342,12/01/2026,yes,,,\n"
        "a4,CVE-2026-0342,,yes,,,\n"
        "a5,CVE-2026-0342,2026-12-01,sometimes,,,\n"
        "a6,CVE-2026-0342,2026-12-01,yes,perhaps,,\n"
        "a7,CVE-2026-0342,2026-12-01,yes,,most,\n"
        "a8,CVE-2026-0342,2026-12-01,yes,,,someday\n"
        ",CVE-2026-0342,2026-12-01,yes,,,\n"
        "a9,CVE-2026-0342\n"
        "\n",
    )
    assert [f.asset_id for f in inv.findings] == ["a1"]
    where = [r.where for r in inv.rejections]
    assert where == [f"inv.csv:{n}" for n in range(3, 12)]
    reasons = " ".join(r.reason for r in inv.rejections)
    for needle in ("not a CVE ID", "first_detected", "publicly_exposed", "automatable", "technical impact"):
        assert needle in reasons


def test_header_must_name_the_key_columns(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="first_detected"):
        _csv(tmp_path, "a1,CVE-2026-0342\n", header="asset_id,cve\n")


def test_empty_file(tmp_path: Path) -> None:
    p = tmp_path / "empty.csv"
    p.write_text("", encoding="utf-8")
    inv = inventory.load(p)
    assert inv.findings == [] and inv.rejections == []


def test_bom_and_schema_aliases(tmp_path: Path) -> None:
    header = (
        "\ufeffhost.id,vulnerability_finding.cve.id,vulnerability_finding.first_found_date,"
        "host.exposed_to_internet,vulnerability_finding.cve.ssvc.automatable,"
        "vulnerability_finding.cve.ssvc.technical_impact,host.interface.ip,host.category\n"
    )
    inv = _csv(
        tmp_path,
        "e0fa7fbfd2e203f4eaefbc296a18576a,CVE-2026-145717,2026-12-09T08:05:34.853Z,YES,true,TOTAL,192.0.2.1,"
        "NETWORKING DEVICE\n",
        header=header,
    )
    (f,) = inv.findings
    assert f.asset_id == "e0fa7fbfd2e203f4eaefbc296a18576a"
    assert f.first_detected == dt.date(2026, 12, 9)
    assert f.publicly_exposed is True and f.automatable is True and f.technical_impact is Impact.TOTAL
    assert f.asset_type == "NETWORKING DEVICE"


def test_jsonl(tmp_path: Path) -> None:
    p = tmp_path / "inv.jsonl"
    lines = [
        json.dumps(
            {
                "asset_id": "a1",
                "cve": "CVE-2026-0342",
                "first_detected": "2026-12-01",
                "publicly_exposed": True,
            }
        ),
        "",
        "not json",
        json.dumps(["list"]),
        json.dumps(
            {"Asset_ID": "a2", "CVE": "cve-2026-0342", "first_detected": "2026-12-02", "exposed": None}
        ),
    ]
    p.write_text("\n".join(lines), encoding="utf-8")
    inv = inventory.load(p)
    assert sorted(f.asset_id for f in inv.findings) == ["a1", "a2"]
    assert inv.by_key()[("a2", "CVE-2026-0342")].publicly_exposed is None
    assert [r.where for r in inv.rejections] == ["inv.jsonl:3", "inv.jsonl:4"]


def test_unknown_format(tmp_path: Path) -> None:
    p = tmp_path / "x.csv"
    p.write_text(HEADER, encoding="utf-8")
    with pytest.raises(InputError):
        inventory.load(p, "xml")
    with pytest.raises(InputError):
        inventory.load(tmp_path / "missing.csv")


def test_duplicates_merge_toward_risk(tmp_path: Path) -> None:
    inv = _csv(
        tmp_path,
        "a1,CVE-2026-0342,2026-12-05,no,no,partial,2027-02-01\n"
        "a1,CVE-2026-0342,2026-12-01,yes,yes,total,2027-01-15\n"
        "a2,CVE-2026-0342,2026-12-05,no,,,\n"
        "a2,CVE-2026-0342,2026-12-06,,,,\n",
    )
    a1 = inv.by_key()[("a1", "CVE-2026-0342")]
    assert a1.first_detected == dt.date(2026, 12, 1)
    assert a1.publicly_exposed is True and a1.automatable is True and a1.technical_impact is Impact.TOTAL
    assert a1.next_upgrade == dt.date(2027, 1, 15)
    assert len(a1.where) == 2 and len(a1.notes) == 3
    a2 = inv.by_key()[("a2", "CVE-2026-0342")]
    assert a2.publicly_exposed is False and a2.first_detected == dt.date(2026, 12, 5)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-12-10", dt.date(2026, 12, 10)),
        ("2026-12-09T23:30:00-08:00", dt.date(2026, 12, 10)),
        ("2026-12-10T01:00:00Z", dt.date(2026, 12, 10)),
        ("2026-12-10T01:00:00", dt.date(2026, 12, 10)),
        ("2028-02-29", dt.date(2028, 2, 29)),
    ],
)
def test_parse_date(raw: str, expected: dt.date) -> None:
    assert parse_date(raw) == expected


@pytest.mark.parametrize("raw", ["", "2026-02-30", "2027-02-29", "12/10/2026", "yesterday"])
def test_parse_date_rejects(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_date(raw)
