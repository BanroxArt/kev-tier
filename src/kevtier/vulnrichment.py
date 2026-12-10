"""Read SSVC decision points from CISA Vulnrichment records.

Vulnrichment publishes one CVE JSON 5 record per CVE ID
(``<year>/<n>xxx/CVE-<year>-<n...>.json`` in github.com/cisagov/vulnrichment).
CISA's values sit in the ADP container whose ``providerMetadata.shortName`` is
``CISA-ADP``, as a metric of ``type: ssvc`` with ``content.options`` like::

    [{"Exploitation": "none"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]

Only Automatable and Technical Impact are used. Exploitation is not the Table 1
KEV decision point: "In the KEV" is answered by the KEV catalog itself, and the
Exploitation value in a record can lag a KEV addition.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import InputError
from .kev import normalize_cve
from .table import Impact

ADP_SHORT_NAME = "CISA-ADP"


@dataclass(frozen=True)
class Ssvc:
    cve: str
    automatable: bool | None
    technical_impact: Impact | None
    timestamp: str
    version: str
    origin: str

    def describe(self) -> str:
        return f"vulnrichment {self.origin} (ssvc {self.version or '?'}, {self.timestamp or 'no timestamp'})"


class Vulnrichment:
    """CVE ID to CISA-ADP SSVC values, loaded from a directory tree, one record, or a JSON list."""

    def __init__(self, records: dict[str, Ssvc]) -> None:
        self.records = records

    def get(self, cve: str) -> Ssvc | None:
        return self.records.get(cve)

    def __len__(self) -> int:
        return len(self.records)

    @classmethod
    def empty(cls) -> Vulnrichment:
        return cls({})

    @classmethod
    def load(cls, path: Path) -> Vulnrichment:
        records: dict[str, Ssvc] = {}
        if path.is_dir():
            for f in sorted(path.rglob("CVE-*.json")):
                _add(records, _read(f), f.name)
        elif path.is_file():
            raw = _read(path)
            items = raw if isinstance(raw, list) else [raw]
            for i, item in enumerate(items):
                _add(records, item, f"{path.name}[{i}]" if isinstance(raw, list) else path.name)
        else:
            raise InputError(f"{path}: no such file or directory")
        return cls(records)


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"{path}: cannot read Vulnrichment record: {exc}") from exc


def _add(records: dict[str, Ssvc], raw: Any, origin: str) -> None:
    ssvc = parse_record(raw, origin)
    if ssvc is None:
        return
    prev = records.get(ssvc.cve)
    if prev is None or ssvc.timestamp > prev.timestamp:
        records[ssvc.cve] = ssvc


def parse_record(raw: Any, origin: str = "<memory>") -> Ssvc | None:
    """Return the newest CISA-ADP SSVC block in one CVE record, or None if it has none."""
    if not isinstance(raw, dict):
        raise InputError(f"{origin}: CVE record is not an object")
    meta = raw.get("cveMetadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("cveId"), str):
        raise InputError(f"{origin}: CVE record has no cveMetadata.cveId")
    try:
        cve = normalize_cve(meta["cveId"])
    except ValueError as exc:
        raise InputError(f"{origin}: {exc}") from exc
    containers = raw.get("containers")
    adps = containers.get("adp") if isinstance(containers, dict) else None
    best: Ssvc | None = None
    for adp in adps if isinstance(adps, list) else []:
        if not isinstance(adp, dict):
            continue
        pm = adp.get("providerMetadata")
        if not isinstance(pm, dict) or pm.get("shortName") != ADP_SHORT_NAME:
            continue
        metrics = adp.get("metrics")
        for m in metrics if isinstance(metrics, list) else []:
            other = m.get("other") if isinstance(m, dict) else None
            if not isinstance(other, dict) or other.get("type") != "ssvc":
                continue
            content = other.get("content")
            if not isinstance(content, dict):
                continue
            found = _options(content.get("options"))
            ts = content.get("timestamp")
            ver = content.get("version")
            cand = Ssvc(
                cve,
                _yes_no(found.get("automatable")),
                _impact(found.get("technical impact")),
                ts if isinstance(ts, str) else "",
                ver if isinstance(ver, str) else "",
                origin,
            )
            if best is None or cand.timestamp > best.timestamp:
                best = cand
    return best


def _options(options: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for opt in options if isinstance(options, list) else []:
        if isinstance(opt, dict):
            for k, v in opt.items():
                if isinstance(k, str) and isinstance(v, str):
                    out[k.strip().lower()] = v.strip().lower()
    return out


def _yes_no(v: str | None) -> bool | None:
    return {"yes": True, "no": False}.get(v or "")


def _impact(v: str | None) -> Impact | None:
    return {"total": Impact.TOTAL, "partial": Impact.PARTIAL}.get(v or "")
