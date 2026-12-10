from __future__ import annotations

from pathlib import Path

from kevtier import triage
from kevtier.sources import SOURCES, Q

ROOT = Path(__file__).parents[1]


def test_every_quote_has_a_source() -> None:
    for q in Q.values():
        assert q.source in SOURCES
        assert q.text == q.text.strip()


def test_sources_doc_lists_every_url() -> None:
    doc = (ROOT / "docs" / "sources.md").read_text(encoding="utf-8")
    for s in SOURCES.values():
        assert s.url in doc, s.key


def test_triage_quotes_are_registered() -> None:
    text = triage.as_text()
    for key in ("triage_scope", "containment"):
        assert Q[key].text in text


def test_readme_carries_attribution_and_disclaimer() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Built and maintained by Art Akopian, CEO of Banrox" in readme
    assert "Engineering checklist, not legal advice." in readme


def test_no_network_outside_fetch() -> None:
    src = ROOT / "src" / "kevtier"
    for f in src.glob("*.py"):
        if f.name != "fetch.py":
            text = f.read_text(encoding="utf-8")
            assert "urllib" not in text and "socket" not in text and "http.client" not in text, f.name
