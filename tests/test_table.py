"""Table 1 checked row by row against an independent transcription.

EXPECTED is typed out a second time from the image, in the image's own words,
and parsed here, so a slip in ``table.ROWS`` cannot also hide in the test.
"""

from __future__ import annotations

import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kevtier.table import ROWS, Decision, Impact, Tier, lookup, tier_for

EXPECTED = """
1  | Yes | Yes | Yes | Total control   | 3 days & forensic triage
2  | Yes | Yes | Yes | Partial control | 3 days
3  | Yes | Yes | No  | Total control   | 3 days & forensic triage
4  | Yes | Yes | No  | Partial control | 14 days
5  | Yes | No  | Yes | Total control   | 3 days
6  | Yes | No  | Yes | Partial control | 14 days
7  | Yes | No  | No  | Total control   | 14 days
8  | Yes | No  | No  | Partial control | 60 days
9  | No  | Yes | Yes | Total control   | 3 days & forensic triage
10 | No  | Yes | Yes | Partial control | 14 days
11 | No  | Yes | No  | Total control   | 14 days
12 | No  | Yes | No  | Partial control | 14 days
13 | No  | No  | Yes | Total control   | 60 days
14 | No  | No  | Yes | Partial control | 60 days
15 | No  | No  | No  | Total control   | Fix on system upgrade
16 | No  | No  | No  | Partial control | Fix on system upgrade
"""


def _expected() -> list[tuple[int, Decision, str]]:
    out = []
    for line in EXPECTED.strip().splitlines():
        row, e, k, a, ti, tl = (c.strip() for c in line.split("|"))
        d = Decision(e == "Yes", k == "Yes", a == "Yes", Impact(ti.split()[0].lower()))
        out.append((int(row), d, tl))
    return out


@pytest.mark.parametrize(("row", "decision", "timeline"), _expected(), ids=lambda x: str(x))
def test_every_row_matches_the_image(row: int, decision: Decision, timeline: str) -> None:
    got_row, tier = lookup(decision)
    assert got_row == row
    assert tier.value.lower() == timeline.lower()


def test_sixteen_distinct_rows_cover_every_combination() -> None:
    assert [r[0] for r in ROWS] == list(range(1, 17))
    combos = {(e, k, a, ti) for _, e, k, a, ti, _ in ROWS}
    assert combos == set(itertools.product([True, False], [True, False], [True, False], list(Impact)))


def test_tier_counts() -> None:
    counts = {t: sum(1 for r in ROWS if r[5] is t) for t in Tier}
    assert counts == {
        Tier.DAYS_3_TRIAGE: 3,
        Tier.DAYS_3: 2,
        Tier.DAYS_14: 6,
        Tier.DAYS_60: 3,
        Tier.UPGRADE: 2,
    }


def test_forensic_triage_rows_are_1_3_9() -> None:
    assert [r[0] for r in ROWS if r[5].forensic_triage] == [1, 3, 9]
    # Every triage row is KEV-listed with total control.
    assert all(r[2] and r[4] is Impact.TOTAL for r in ROWS if r[5].forensic_triage)


def test_days_and_schema_labels() -> None:
    assert [t.days for t in Tier] == [3, 3, 14, 60, None]
    assert Tier.DAYS_3_TRIAGE.schema_label == "3 Days & Forensic Triage"
    assert Tier.UPGRADE.schema_label == "Fix on System Upgrade"


def test_kev_half_only_yields_3_or_14_days() -> None:
    kev_tiers = {r[5] for r in ROWS if r[2]}
    assert kev_tiers == {Tier.DAYS_3_TRIAGE, Tier.DAYS_3, Tier.DAYS_14}


def test_technical_impact_does_not_matter_when_internal_and_not_kev() -> None:
    for auto in (True, False):
        assert tier_for(Decision(False, False, auto, Impact.TOTAL)) is tier_for(
            Decision(False, False, auto, Impact.PARTIAL)
        )


# Monotonicity. Checked by hand against the image first (all 32 single-point
# flips), then here: moving any one decision point toward risk (No -> Yes,
# Partial -> Total) never gives a later tier. It is not strict: some flips keep
# the tier, listed below so a change to the table shows up.
def _flips() -> list[tuple[Decision, Decision]]:
    pairs = []
    for _, e, k, a, ti, _ in ROWS:
        d = Decision(e, k, a, ti)
        if not e:
            pairs.append((d, Decision(True, k, a, ti)))
        if not k:
            pairs.append((d, Decision(e, True, a, ti)))
        if not a:
            pairs.append((d, Decision(e, k, True, ti)))
        if ti is Impact.PARTIAL:
            pairs.append((d, Decision(e, k, a, Impact.TOTAL)))
    return pairs


def test_monotone_exhaustive() -> None:
    pairs = _flips()
    assert len(pairs) == 32
    for low, high in pairs:
        assert tier_for(high).rank <= tier_for(low).rank, (low, high)


def test_flips_that_do_not_change_the_tier() -> None:
    same = sorted((lookup(lo)[0], lookup(hi)[0]) for lo, hi in _flips() if tier_for(lo) is tier_for(hi))
    # (from row, to row): exposure 9->1 and 12->4; automatable 3->1 and 12->10;
    # technical impact 12->11, 14->13 and 16->15. Every other flip moves the deadline in.
    assert same == [(3, 1), (9, 1), (12, 4), (12, 10), (12, 11), (14, 13), (16, 15)]


decisions = st.builds(Decision, st.booleans(), st.booleans(), st.booleans(), st.sampled_from(list(Impact)))


@given(decisions, st.sampled_from(["e", "k", "a", "t"]))
def test_monotone_property(d: Decision, point: str) -> None:
    raised = Decision(
        d.publicly_exposed or point == "e",
        d.in_kev or point == "k",
        d.automatable or point == "a",
        Impact.TOTAL if point == "t" else d.technical_impact,
    )
    assert tier_for(raised).rank <= tier_for(d).rank


@given(decisions, decisions)
def test_monotone_over_the_product_order(a: Decision, b: Decision) -> None:
    # If b is at least as risky as a on every point, b's tier is no later.
    def ge(x: bool, y: bool) -> bool:
        return x or not y

    if (
        ge(b.publicly_exposed, a.publicly_exposed)
        and ge(b.in_kev, a.in_kev)
        and ge(b.automatable, a.automatable)
        and (b.technical_impact is Impact.TOTAL or a.technical_impact is Impact.PARTIAL)
    ):
        assert tier_for(b).rank <= tier_for(a).rank


def test_days_are_monotone_with_rank() -> None:
    fixed = [t for t in Tier if t.days is not None]
    assert all(x.days <= y.days for x, y in itertools.pairwise(fixed))  # type: ignore[operator]
