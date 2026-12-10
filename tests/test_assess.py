from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kevtier.assess import Assessor, Clock, Unknown
from kevtier.inventory import Finding
from kevtier.kev import KevCatalog
from kevtier.table import Impact, Tier
from kevtier.vulnrichment import Vulnrichment

D = dt.date
AS_OF_DEFAULT = D(2026, 12, 10)


def finding(
    cve: str = "CVE-2026-0342",
    first: dt.date = AS_OF_DEFAULT,
    exposed: bool | None = True,
    auto: bool | None = None,
    impact: Impact | None = None,
    upgrade: dt.date | None = None,
    ip: str = "",
    asset_type: str = "",
    asset: str = "asset-1",
) -> Finding:
    return Finding(asset, cve, first, exposed, auto, impact, upgrade, ip, asset_type, ["t:1"])


def catalog(*entries: tuple[str, str]) -> KevCatalog:
    return KevCatalog.from_json(
        {"catalogVersion": "test", "vulnerabilities": [{"cveID": c, "dateAdded": d} for c, d in entries]}
    )


NO_KEV = catalog()


@pytest.mark.parametrize(
    ("cve", "tier", "row"),
    [
        ("CVE-2026-142748", Tier.DAYS_3_TRIAGE, 1),  # automatable yes, total
        ("CVE-2026-52910", Tier.DAYS_3_TRIAGE, 3),  # automatable no, total
        ("CVE-2026-23871", Tier.DAYS_14, 4),  # automatable no, partial
    ],
)
def test_matches_cisa_kev_due_date_for_exposed_asset(
    kev_new: KevCatalog, vr: Vulnrichment, cve: str, tier: Tier, row: int
) -> None:
    # Detected the day CISA listed it, on an exposed asset: our due date equals the catalog's.
    entry = kev_new.get(cve)
    assert entry is not None
    a = Assessor(kev_new, vr).assess(finding(cve, entry.date_added, True), D(2026, 12, 10))
    assert (a.tier, a.row) == (tier, row)
    assert a.due == entry.due_date
    assert a.forensic_triage is entry.forensic_triage
    assert not a.flags
    assert a.automatable.source.startswith("vulnrichment")


def test_provenance(kev_new: KevCatalog, vr: Vulnrichment) -> None:
    a = Assessor(kev_new, vr).assess(finding("CVE-2026-52910", D(2026, 12, 9), False), D(2026, 12, 10))
    assert a.publicly_exposed.source == "inventory"
    assert a.in_kev.source == "KEV 2026.12.10: listed, dateAdded 2026-12-09"
    assert "CVE-2026-52910.json" in a.automatable.source and "2.0.3" in a.automatable.source
    assert (a.row, a.tier) == (11, Tier.DAYS_14)
    # The catalog says forensic triage for this CVE; for an internal asset Table 1 does not.
    assert "kev_triage_differs" in a.flags


def test_override_beats_vulnrichment_and_is_flagged(kev_new: KevCatalog, vr: Vulnrichment) -> None:
    f = finding("CVE-2026-142748", D(2026, 12, 9), True, auto=False, impact=Impact.PARTIAL)
    a = Assessor(kev_new, vr).assess(f, D(2026, 12, 10))
    assert (a.row, a.tier) == (4, Tier.DAYS_14)
    assert "automatable_override_differs" in a.flags and "technical_impact_override_differs" in a.flags
    assert "CISA ADP says yes" in a.automatable.source


def test_conservative_unknowns() -> None:
    a = Assessor(NO_KEV).assess(finding(exposed=None), D(2026, 12, 10))
    assert (a.row, a.tier) == (5, Tier.DAYS_3)
    assert a.publicly_exposed.unknown and a.automatable.unknown and a.technical_impact.unknown
    assert {"exposure_unknown", "automatable_unknown", "technical_impact_unknown"} <= set(a.flags)


def test_cisa_policy_non_kev() -> None:
    cisa = Assessor(NO_KEV, unknown=Unknown.CISA)
    internal = cisa.assess(finding(exposed=None, ip="192.0.2.10", asset_type="server"), D(2026, 12, 10))
    assert (internal.row, internal.tier) == (15, Tier.UPGRADE)
    assert internal.automatable.value is False and internal.technical_impact.value is Impact.TOTAL
    routable = cisa.assess(finding(exposed=None, ip="8.8.8.8"), D(2026, 12, 10))
    assert routable.publicly_exposed.value is True and (routable.row, routable.tier) == (7, Tier.DAYS_14)
    network = cisa.assess(finding(exposed=None, asset_type="NETWORKING DEVICE"), D(2026, 12, 10))
    assert network.publicly_exposed.value is True
    bad_ip = cisa.assess(finding(exposed=None, ip="not-an-ip"), D(2026, 12, 10))
    assert bad_ip.publicly_exposed.value is False


def test_cisa_policy_kev_listed_gaps_stay_conservative() -> None:
    kev = catalog(("CVE-2026-0342", "2026-12-10"))
    a = Assessor(kev, unknown=Unknown.CISA).assess(finding(exposed=None), D(2026, 12, 10))
    assert a.publicly_exposed.value is True
    assert a.automatable.value is True and a.technical_impact.value is Impact.TOTAL
    assert "kev_without_vulnrichment" in a.flags and a.flags.count("kev_without_vulnrichment") == 1
    assert a.tier is Tier.DAYS_3_TRIAGE


def test_clock_earliest_and_latest() -> None:
    kev = catalog(("CVE-2026-0342", "2026-12-10"))
    f = finding(first=D(2026, 12, 1), auto=False, impact=Impact.PARTIAL)  # row 4, 14 days
    early = Assessor(kev).assess(f, D(2026, 12, 10))
    assert early.clock_start == D(2026, 12, 1) and early.clock_basis == "first_detected"
    assert early.due == D(2026, 12, 15)
    late = Assessor(kev, clock=Clock.LATEST).assess(f, D(2026, 12, 10))
    assert late.clock_start == D(2026, 12, 10) and late.clock_basis == "kev_date_added"
    assert late.due == D(2026, 12, 24) and "clock_latest_mode" in late.flags
    kev_first = Assessor(kev).assess(finding(first=D(2026, 12, 20)), D(2026, 12, 20))
    assert kev_first.clock_start == D(2026, 12, 10) and kev_first.clock_basis == "kev_date_added"
    same = Assessor(kev).assess(finding(first=D(2026, 12, 10)), D(2026, 12, 10))
    assert same.clock_basis == "first_detected = kev_date_added"


def test_deadline_before_kev_listing_is_flagged() -> None:
    kev = catalog(("CVE-2026-136858", "2026-12-10"))
    f = finding("CVE-2026-136858", D(2026, 11, 30), False, True, Impact.TOTAL)
    a = Assessor(kev).assess(f, D(2026, 12, 10))
    assert a.due == D(2026, 12, 3) and a.status == "overdue" and a.days_left == -7
    assert "due_before_kev_addition" in a.flags


@pytest.mark.parametrize(
    ("first", "tier_days", "due"),
    [
        (D(2028, 2, 27), 3, D(2028, 3, 1)),  # leap year: Feb 29 counts
        (D(2027, 2, 27), 3, D(2027, 3, 2)),
        (D(2026, 12, 30), 3, D(2027, 1, 2)),  # year boundary
        (D(2026, 12, 20), 14, D(2027, 1, 3)),
        (D(2026, 11, 1), 60, D(2026, 12, 31)),
    ],
)
def test_calendar_day_arithmetic(first: dt.date, tier_days: int, due: dt.date) -> None:
    impact, auto, exposed = {
        3: (Impact.TOTAL, True, True),
        14: (Impact.PARTIAL, True, True),
        60: (Impact.PARTIAL, False, True),
    }[tier_days]
    a = Assessor(NO_KEV).assess(finding(first=first, exposed=exposed, auto=auto, impact=impact), first)
    assert a.tier.days == tier_days and a.due == due


def test_status_boundaries() -> None:
    f = finding(first=D(2026, 12, 1), auto=True, impact=Impact.TOTAL)  # row 5, due Dec 4
    s = Assessor(NO_KEV)
    assert s.assess(f, D(2026, 12, 3)).status == "open"
    assert s.assess(f, D(2026, 12, 4)).status == "due_today"
    assert s.assess(f, D(2026, 12, 5)).status == "overdue"


def test_fix_on_upgrade() -> None:
    s = Assessor(NO_KEV)
    f = finding(exposed=False, auto=False, impact=Impact.PARTIAL)
    a = s.assess(f, D(2026, 12, 10))
    assert (a.row, a.tier, a.due, a.status) == (16, Tier.UPGRADE, None, "upgrade")
    assert "upgrade_date_unknown" in a.flags
    f.next_upgrade = D(2027, 1, 5)
    b = s.assess(f, D(2027, 1, 6))
    assert b.due == D(2027, 1, 5) and b.status == "overdue"
    g = finding(auto=True, impact=Impact.TOTAL, upgrade=D(2027, 6, 1))
    c = s.assess(g, D(2026, 12, 10))
    assert c.due == D(2026, 12, 13)
    assert any("next_upgrade ignored" in n for n in c.notes)


def test_detected_after_as_of_flag() -> None:
    a = Assessor(NO_KEV).assess(finding(first=D(2026, 12, 12)), D(2026, 12, 10))
    assert "detected_after_as_of" in a.flags


def test_old_kev_entries_do_not_raise_triage_mismatch(kev_new: KevCatalog) -> None:
    a = Assessor(kev_new).assess(finding("CVE-2021-27104", D(2026, 10, 1), False), D(2026, 12, 10))
    assert a.clock_start == D(2021, 11, 3)
    assert "kev_triage_differs" not in a.flags


def test_work_queue_order(kev_new: KevCatalog) -> None:
    fs = [
        finding(asset="later", first=D(2026, 12, 9), auto=False, impact=Impact.PARTIAL),
        finding(asset="upgrade", exposed=False, auto=False, impact=Impact.TOTAL),
        finding(asset="late", first=D(2026, 11, 1), auto=True, impact=Impact.TOTAL),
        finding(asset="soon", first=D(2026, 12, 9), auto=True, impact=Impact.TOTAL),
    ]
    q = Assessor(NO_KEV).assess_all(fs, D(2026, 12, 10))
    assert [a.asset_id for a in q] == ["late", "soon", "later", "upgrade"]


bools = st.one_of(st.none(), st.booleans())
impacts = st.one_of(st.none(), st.sampled_from(list(Impact)))
days = st.dates(min_value=D(2020, 1, 1), max_value=D(2030, 12, 31))


@given(bools, bools, impacts, st.booleans(), days, days)
def test_conservative_never_later_than_any_filled_in_value(
    exposed: bool | None,
    auto: bool | None,
    impact: Impact | None,
    in_kev: bool,
    first: dt.date,
    added: dt.date,
) -> None:
    kev = catalog(("CVE-2026-0342", added.isoformat())) if in_kev else NO_KEV
    base = Assessor(kev).assess(finding(first=first, exposed=exposed, auto=auto, impact=impact), first)
    for e in [exposed] if exposed is not None else [True, False]:
        for a in [auto] if auto is not None else [True, False]:
            for t in [impact] if impact is not None else list(Impact):
                filled = Assessor(kev).assess(finding(first=first, exposed=e, auto=a, impact=t), first)
                assert base.tier.rank <= filled.tier.rank


@given(bools, bools, impacts, days, days)
def test_due_never_before_clock_and_earliest_never_later(
    exposed: bool | None, auto: bool | None, impact: Impact | None, first: dt.date, added: dt.date
) -> None:
    kev = catalog(("CVE-2026-0342", added.isoformat()))
    f = finding(first=first, exposed=exposed, auto=auto, impact=impact)
    e = Assessor(kev).assess(f, first)
    la = Assessor(kev, clock=Clock.LATEST).assess(f, first)
    assert e.clock_start == min(first, added) and la.clock_start == max(first, added)
    assert e.due is not None and la.due is not None
    assert e.clock_start <= e.due <= la.due
    assert e.tier is la.tier


@given(days, st.integers(min_value=-400, max_value=400))
def test_days_left_is_due_minus_as_of(first: dt.date, offset: int) -> None:
    as_of = first + dt.timedelta(days=offset)
    a = Assessor(NO_KEV).assess(finding(first=first, auto=False, impact=Impact.PARTIAL), as_of)
    assert a.due == first + dt.timedelta(days=60)
    assert a.days_left == 60 - offset
    assert (a.status == "overdue") == (offset > 60)
