from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from kevtier.errors import InputError
from kevtier.fetch import vulnrichment_path
from kevtier.kev import KevCatalog, normalize_cve
from kevtier.table import Impact
from kevtier.vulnrichment import Vulnrichment, parse_record


def test_catalog_loads(kev_new: KevCatalog, kev_old: KevCatalog) -> None:
    assert kev_new.version == "2026.12.10"
    assert kev_old.version == "2026.12.09"
    e = kev_new.get("CVE-2026-145717")
    assert e is not None
    assert e.date_added == dt.date(2026, 12, 9)
    assert e.due_date == dt.date(2026, 12, 12)
    assert e.forensic_triage is True
    assert e.vendor == "F5"
    assert "CVE-2026-136858" in kev_new and "CVE-2026-136858" not in kev_old


def test_kev_due_dates_fit_the_kev_half_of_table_1(kev_new: KevCatalog) -> None:
    # Entries added since the directive carry a dueDate of dateAdded + 3 or + 14 days.
    for e in kev_new.entries.values():
        if e.date_added >= dt.date(2026, 6, 10):
            assert e.due_date is not None
            gap = (e.due_date - e.date_added).days
            assert (gap, e.forensic_triage) in {(3, True), (3, False), (14, False)}, e.cve


@pytest.mark.parametrize(
    "raw",
    [
        [],
        {"vulnerabilities": []},
        {"catalogVersion": "x", "vulnerabilities": {}},
        {"catalogVersion": "x", "vulnerabilities": ["CVE-2026-0342"]},
        {"catalogVersion": "x", "vulnerabilities": [{"cveID": "nope", "dateAdded": "2026-12-10"}]},
        {"catalogVersion": "x", "vulnerabilities": [{"cveID": "CVE-2026-0342", "dateAdded": "12/10/2026"}]},
        {"catalogVersion": "x", "vulnerabilities": [{"cveID": "CVE-2026-0342"}]},
    ],
)
def test_malformed_catalog(raw: Any) -> None:
    with pytest.raises(InputError):
        KevCatalog.from_json(raw)


def test_unreadable_catalog(tmp_path: Path) -> None:
    p = tmp_path / "kev.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(InputError, match=r"kev\.json"):
        KevCatalog.load(p)
    with pytest.raises(InputError):
        KevCatalog.load(tmp_path / "missing.json")


def test_duplicate_entry_keeps_earlier_date() -> None:
    cat = KevCatalog.from_json(
        {
            "catalogVersion": "t",
            "vulnerabilities": [
                {"cveID": "CVE-2026-0342", "dateAdded": "2026-12-10"},
                {"cveID": "cve-2026-0342", "dateAdded": "2026-12-08"},
            ],
        }
    )
    e = cat.get("CVE-2026-0342")
    assert e is not None and e.date_added == dt.date(2026, 12, 8)
    assert e.due_date is None and e.forensic_triage is None


@pytest.mark.parametrize("bad", ["", "CVE-26-1", "CVE-2026-12", "CVE-2026-0342x", "2026-0342"])
def test_normalize_cve_rejects(bad: str) -> None:
    with pytest.raises(ValueError):
        normalize_cve(bad)


def test_normalize_cve_accepts() -> None:
    assert normalize_cve(" cve-2026-145717 ") == "CVE-2026-145717"


def test_vulnrichment_real_records(vr: Vulnrichment) -> None:
    assert len(vr) == 3
    net = vr.get("CVE-2026-142748")
    assert net is not None and net.automatable is True and net.technical_impact is Impact.TOTAL
    assert net.version == "2.0.3"
    kern = vr.get("CVE-2026-52910")
    assert kern is not None and kern.automatable is False and kern.technical_impact is Impact.TOTAL
    wa = vr.get("CVE-2026-23871")
    assert wa is not None and wa.automatable is False and wa.technical_impact is Impact.PARTIAL


def _record(cve: str, adps: list[Any]) -> dict[str, Any]:
    return {"cveMetadata": {"cveId": cve}, "containers": {"cna": {}, "adp": adps}}


def _ssvc(short: str, options: list[dict[str, str]], ts: str) -> dict[str, Any]:
    return {
        "providerMetadata": {"shortName": short},
        "metrics": [
            {"other": {"type": "ssvc", "content": {"options": options, "timestamp": ts, "version": "2.0.3"}}}
        ],
    }


def test_only_cisa_adp_counts_and_newest_wins() -> None:
    rec = _record(
        "CVE-2026-0342",
        [
            _ssvc(
                "OTHER-ADP", [{"Automatable": "yes"}, {"Technical Impact": "total"}], "2026-12-11T00:00:00Z"
            ),
            _ssvc(
                "CISA-ADP", [{"Automatable": "no"}, {"Technical Impact": "partial"}], "2026-12-01T00:00:00Z"
            ),
            _ssvc(
                "CISA-ADP", [{"Automatable": "yes"}, {"Technical Impact": "partial"}], "2026-12-05T00:00:00Z"
            ),
        ],
    )
    s = parse_record(rec)
    assert s is not None
    assert s.automatable is True and s.technical_impact is Impact.PARTIAL
    assert s.timestamp.startswith("2026-12-05")


def test_record_without_ssvc_and_odd_values() -> None:
    assert parse_record(_record("CVE-2026-0342", [])) is None
    assert parse_record({"cveMetadata": {"cveId": "CVE-2026-0342"}}) is None
    s = parse_record(_record("CVE-2026-0342", [_ssvc("CISA-ADP", [{"Automatable": "maybe"}], "")]))
    assert s is not None and s.automatable is None and s.technical_impact is None


@pytest.mark.parametrize("raw", [[], {"containers": {}}, {"cveMetadata": {"cveId": "bad"}}])
def test_malformed_record(raw: Any) -> None:
    with pytest.raises(InputError):
        parse_record(raw)


def test_vulnrichment_from_list_file_and_bad_paths(tmp_path: Path) -> None:
    rec = _record("CVE-2026-0342", [_ssvc("CISA-ADP", [{"Automatable": "no"}], "t")])
    p = tmp_path / "records.json"
    p.write_text(json.dumps([rec]), encoding="utf-8")
    v = Vulnrichment.load(p)
    s = v.get("CVE-2026-0342")
    assert s is not None and s.automatable is False
    with pytest.raises(InputError):
        Vulnrichment.load(tmp_path / "nothing-here")
    bad = tmp_path / "dir" / "CVE-2026-0342.json"
    bad.parent.mkdir()
    bad.write_text("[", encoding="utf-8")
    with pytest.raises(InputError):
        Vulnrichment.load(bad.parent)


@pytest.mark.parametrize(
    ("cve", "path"),
    [
        ("CVE-2026-145717", "2026/145xxx/CVE-2026-145717.json"),
        ("CVE-2026-0342", "2026/0xxx/CVE-2026-0342.json"),
        ("CVE-2026-23871", "2026/23xxx/CVE-2026-23871.json"),
        ("CVE-2021-27104", "2021/27xxx/CVE-2021-27104.json"),
    ],
)
def test_repository_layout(cve: str, path: str) -> None:
    assert vulnrichment_path(cve) == path


def test_fixture_layout_matches(vr: Vulnrichment) -> None:
    root = Path(__file__).parent / "data" / "vulnrichment"
    for f in root.rglob("CVE-*.json"):
        assert f.relative_to(root).as_posix() == vulnrichment_path(f.stem)
