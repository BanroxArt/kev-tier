"""Read a scan or inventory export (CSV or JSON Lines) into findings.

One finding is one CVE ID on one asset. Column names are matched without regard
to case, and the field names from the BOD 26-04 standardized data schema
(``host.id``, ``vulnerability_finding.cve.id`` and so on) are accepted as
aliases, so a CDM-shaped export can be fed in unchanged.

Rows that cannot be used are returned as rejections with the file and line, not
dropped and not guessed at.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .dates import parse_date
from .errors import InputError
from .kev import normalize_cve
from .table import Impact

ALIASES: dict[str, tuple[str, ...]] = {
    "asset_id": ("asset_id", "asset", "host_id", "host.id"),
    "cve": ("cve", "cve_id", "cveid", "vulnerability_finding.cve.id"),
    "first_detected": (
        "first_detected",
        "first_found",
        "first_found_date",
        "vulnerability_finding.first_found_date",
    ),
    "publicly_exposed": (
        "publicly_exposed",
        "exposed",
        "exposed_to_internet",
        "host.exposed_to_internet",
    ),
    "automatable": ("automatable", "vulnerability_finding.cve.ssvc.automatable"),
    "technical_impact": ("technical_impact", "vulnerability_finding.cve.ssvc.technical_impact"),
    "next_upgrade": ("next_upgrade", "next_upgrade_date"),
    "ip": ("ip", "host.interface.ip"),
    "asset_type": ("asset_type", "host.category"),
}
_ALIAS_TO_FIELD = {a: f for f, names in ALIASES.items() for a in names}

_UNKNOWN = frozenset({"", "unknown", "null", "none", "n/a", "na", "?", "-"})
_YES = frozenset({"yes", "y", "true", "t", "1", "public", "external"})
_NO = frozenset({"no", "n", "false", "f", "0", "internal", "private"})


@dataclass(frozen=True)
class Rejection:
    where: str
    reason: str


@dataclass
class Finding:
    asset_id: str
    cve: str
    first_detected: dt.date
    publicly_exposed: bool | None
    automatable: bool | None
    technical_impact: Impact | None
    next_upgrade: dt.date | None
    ip: str
    asset_type: str
    where: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str]:
        return (self.asset_id, self.cve)


@dataclass
class Inventory:
    findings: list[Finding]
    rejections: list[Rejection]
    path: str

    def by_key(self) -> dict[tuple[str, str], Finding]:
        return {f.key: f for f in self.findings}


def parse_bool(value: Any) -> bool | None:
    """yes/no style value; None when blank or explicitly unknown. Raises ValueError otherwise."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise ValueError(f"not yes/no: {value!r}")
    s = str(value).strip().lower()
    if s in _UNKNOWN:
        return None
    if s in _YES:
        return True
    if s in _NO:
        return False
    raise ValueError(f"not yes/no: {value!r}")


def parse_impact(value: Any) -> Impact | None:
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in _UNKNOWN:
        return None
    s = s.removesuffix(" control").removesuffix(" impact").strip()
    if s == "total":
        return Impact.TOTAL
    if s == "partial":
        return Impact.PARTIAL
    raise ValueError(f"technical impact must be total or partial: {value!r}")


def load(path: Path, fmt: str | None = None) -> Inventory:
    """Load and merge an inventory file. ``fmt`` is "csv" or "jsonl"; by default it follows the suffix."""
    kind = fmt or ("csv" if path.suffix.lower() in (".csv", ".tsv") else "jsonl")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{path}: cannot read inventory: {exc}") from exc
    if kind == "csv":
        rows = _csv_rows(text, path.name, "\t" if path.suffix.lower() == ".tsv" else ",")
    elif kind == "jsonl":
        rows = _jsonl_rows(text, path.name)
    else:
        raise InputError(f"unknown inventory format {kind!r} (csv or jsonl)")
    return from_rows(rows, str(path))


def from_rows(rows: Iterable[tuple[str, dict[str, Any] | str]], path: str = "<memory>") -> Inventory:
    """Build an inventory from (location, row) pairs. A str row is a parse error for that location."""
    merged: dict[tuple[str, str], Finding] = {}
    rejections: list[Rejection] = []
    for where, row in rows:
        if isinstance(row, str):
            rejections.append(Rejection(where, row))
            continue
        try:
            f = _finding(row, where)
        except ValueError as exc:
            rejections.append(Rejection(where, str(exc)))
            continue
        prev = merged.get(f.key)
        merged[f.key] = f if prev is None else _merge(prev, f)
    return Inventory(list(merged.values()), rejections, path)


def _csv_rows(text: str, name: str, delimiter: str) -> Iterator[tuple[str, dict[str, Any] | str]]:
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        return
    except csv.Error as exc:
        raise InputError(f"{name}: bad CSV header: {exc}") from exc
    cols = [h.strip().lower() for h in header]
    _check_header(cols, name)
    while True:
        try:
            values = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            yield f"{name}:{reader.line_num}", f"bad CSV: {exc}"
            return
        where = f"{name}:{reader.line_num}"
        if not any(v.strip() for v in values):
            continue
        if len(values) != len(cols):
            yield where, f"expected {len(cols)} columns, got {len(values)}"
            continue
        yield where, dict(zip(cols, values, strict=True))


def _check_header(cols: list[str], name: str) -> None:
    known = {_ALIAS_TO_FIELD[c] for c in cols if c in _ALIAS_TO_FIELD}
    missing = [f for f in ("asset_id", "cve", "first_detected") if f not in known]
    if missing:
        raise InputError(f"{name}: header has no column for {', '.join(missing)}")


def _jsonl_rows(text: str, name: str) -> Iterator[tuple[str, dict[str, Any] | str]]:
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        where = f"{name}:{n}"
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            yield where, f"bad JSON: {exc.msg}"
            continue
        if not isinstance(obj, dict):
            yield where, "line is not a JSON object"
            continue
        yield where, {str(k).strip().lower(): v for k, v in obj.items()}


def _pick(row: dict[str, Any], name: str) -> Any:
    """Value for a canonical field, from whichever alias is present and non-blank."""
    found: Any = None
    for alias in ALIASES[name]:
        if alias in row:
            v = row[alias]
            if v is not None and not (isinstance(v, str) and not v.strip()):
                return v
            found = v if found is None else found
    return found


def _text(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _finding(row: dict[str, Any], where: str) -> Finding:
    asset = _text(_pick(row, "asset_id"))
    if not asset:
        raise ValueError("asset_id is empty")
    cve = normalize_cve(_text(_pick(row, "cve")))
    fd = _text(_pick(row, "first_detected"))
    if not fd:
        raise ValueError("first_detected is empty; the remediation clock cannot start without it")
    try:
        first = parse_date(fd)
    except ValueError as exc:
        raise ValueError(f"first_detected {fd!r}: {exc}") from exc
    nu = _text(_pick(row, "next_upgrade"))
    try:
        upgrade = parse_date(nu) if nu and nu.lower() not in _UNKNOWN else None
    except ValueError as exc:
        raise ValueError(f"next_upgrade {nu!r}: {exc}") from exc
    try:
        exposed = parse_bool(_pick(row, "publicly_exposed"))
    except ValueError as exc:
        raise ValueError(f"publicly_exposed: {exc}") from exc
    try:
        auto = parse_bool(_pick(row, "automatable"))
    except ValueError as exc:
        raise ValueError(f"automatable: {exc}") from exc
    impact = parse_impact(_pick(row, "technical_impact"))
    return Finding(
        asset_id=asset,
        cve=cve,
        first_detected=first,
        publicly_exposed=exposed,
        automatable=auto,
        technical_impact=impact,
        next_upgrade=upgrade,
        ip=_text(_pick(row, "ip")),
        asset_type=_text(_pick(row, "asset_type")),
        where=[where],
    )


def _merge(a: Finding, b: Finding) -> Finding:
    """Two rows for the same asset and CVE (for example two scanners).

    The earlier detection date wins, because that is when the clock started.
    Exposure is Yes if any row says Yes: the directive says that if one method
    finds a system publicly exposed, the decision point is Yes. Disagreeing
    overrides resolve toward the riskier value and are noted.
    """
    notes = [*a.notes, *b.notes]
    if a.automatable is not None and b.automatable is not None and a.automatable != b.automatable:
        notes.append("rows disagree on automatable; using yes")
    if (
        a.technical_impact is not None
        and b.technical_impact is not None
        and a.technical_impact != b.technical_impact
    ):
        notes.append("rows disagree on technical_impact; using total")
    if (
        a.publicly_exposed is not None
        and b.publicly_exposed is not None
        and a.publicly_exposed != b.publicly_exposed
    ):
        notes.append("rows disagree on publicly_exposed; any yes wins")
    upgrades = [d for d in (a.next_upgrade, b.next_upgrade) if d is not None]
    return Finding(
        asset_id=a.asset_id,
        cve=a.cve,
        first_detected=min(a.first_detected, b.first_detected),
        publicly_exposed=_any_true(a.publicly_exposed, b.publicly_exposed),
        automatable=_any_true(a.automatable, b.automatable),
        technical_impact=(
            Impact.TOTAL
            if Impact.TOTAL in (a.technical_impact, b.technical_impact)
            else a.technical_impact or b.technical_impact
        ),
        next_upgrade=min(upgrades) if upgrades else None,
        ip=a.ip or b.ip,
        asset_type=a.asset_type or b.asset_type,
        where=[*a.where, *b.where],
        notes=notes,
    )


def _any_true(a: bool | None, b: bool | None) -> bool | None:
    if a is True or b is True:
        return True
    if a is None and b is None:
        return None
    return False
