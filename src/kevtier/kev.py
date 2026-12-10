"""Loader for CISA's Known Exploited Vulnerabilities catalog (the JSON feed)."""

from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dates import parse_date
from .errors import InputError

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def normalize_cve(value: str) -> str:
    """Upper-case and strip a CVE ID; raise ValueError if it is not one."""
    cve = value.strip().upper()
    if not CVE_RE.match(cve):
        raise ValueError(f"not a CVE ID: {value!r}")
    return cve


@dataclass(frozen=True)
class KevEntry:
    cve: str
    date_added: dt.date
    due_date: dt.date | None
    vendor: str
    product: str
    name: str
    forensic_triage: bool | None
    ransomware: str
    notes: str


@dataclass(frozen=True)
class KevCatalog:
    version: str
    released: str
    entries: dict[str, KevEntry]
    path: str

    def get(self, cve: str) -> KevEntry | None:
        return self.entries.get(cve)

    def __contains__(self, cve: object) -> bool:
        return cve in self.entries

    def __len__(self) -> int:
        return len(self.entries)

    @classmethod
    def load(cls, path: Path) -> KevCatalog:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InputError(f"{path}: cannot read KEV catalog: {exc}") from exc
        return cls.from_json(raw, str(path))

    @classmethod
    def from_json(cls, raw: Any, path: str = "<memory>") -> KevCatalog:
        if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), list):
            raise InputError(f"{path}: not a KEV catalog (no 'vulnerabilities' list)")
        version = raw.get("catalogVersion")
        if not isinstance(version, str) or not version:
            raise InputError(f"{path}: KEV catalog has no catalogVersion")
        entries: dict[str, KevEntry] = {}
        for i, v in enumerate(raw["vulnerabilities"]):
            where = f"{path}: vulnerabilities[{i}]"
            if not isinstance(v, dict):
                raise InputError(f"{where}: not an object")
            try:
                cve = normalize_cve(_str(v, "cveID"))
                added = parse_date(_str(v, "dateAdded"))
                due_raw = v.get("dueDate")
                due = parse_date(due_raw) if isinstance(due_raw, str) and due_raw.strip() else None
            except ValueError as exc:
                raise InputError(f"{where}: {exc}") from exc
            ft = v.get("forensicTriage")
            entry = KevEntry(
                cve=cve,
                date_added=added,
                due_date=due,
                vendor=_opt(v, "vendorProject"),
                product=_opt(v, "product"),
                name=_opt(v, "vulnerabilityName"),
                forensic_triage=(ft.strip().lower() == "yes") if isinstance(ft, str) and ft.strip() else None,
                ransomware=_opt(v, "knownRansomwareCampaignUse"),
                notes=_opt(v, "notes"),
            )
            prev = entries.get(cve)
            # A CVE listed twice keeps the earlier dateAdded: that is the date the clock could first start.
            if prev is None or entry.date_added < prev.date_added:
                entries[cve] = entry
        released = raw.get("dateReleased")
        return cls(version, released if isinstance(released, str) else "", entries, path)


def _str(v: dict[str, Any], key: str) -> str:
    val = v.get(key)
    if not isinstance(val, str):
        raise ValueError(f"missing or non-string {key}")
    return val


def _opt(v: dict[str, Any], key: str) -> str:
    val = v.get(key)
    return val if isinstance(val, str) else ""
