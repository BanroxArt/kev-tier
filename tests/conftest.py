from __future__ import annotations

from pathlib import Path

import pytest

from kevtier.kev import KevCatalog
from kevtier.vulnrichment import Vulnrichment

DATA = Path(__file__).parent / "data"


@pytest.fixture(scope="session")
def kev_new() -> KevCatalog:
    return KevCatalog.load(DATA / "kev-2026.12.10.json")


@pytest.fixture(scope="session")
def kev_old() -> KevCatalog:
    return KevCatalog.load(DATA / "kev-2026.12.09.json")


@pytest.fixture(scope="session")
def vr() -> Vulnrichment:
    return Vulnrichment.load(DATA / "vulnrichment")
