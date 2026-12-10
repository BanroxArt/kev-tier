"""Command line: kev-tier assess | diff | fetch | table | triage."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, diff, fetch, inventory, report, triage
from .assess import Assessor, Clock, Unknown
from .dates import parse_date
from .errors import InputError
from .kev import KevCatalog
from .table import ROWS
from .vulnrichment import Vulnrichment

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FLAGGED = 2  # assess: something overdue; diff: some deadline moved in
EXIT_REJECTED = 4  # some input rows could not be used


def _date(s: str) -> dt.date:
    try:
        return parse_date(s)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"bad date {s!r}: {exc}") from exc


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--as-of", type=_date, default=None, help="date to count days left from (default: today)")
    p.add_argument(
        "--unknown",
        choices=[u.value for u in Unknown],
        default=Unknown.CONSERVATIVE.value,
        help="how to resolve values nobody supplied (default: conservative)",
    )
    p.add_argument(
        "--clock",
        choices=[c.value for c in Clock],
        default=Clock.EARLIEST.value,
        help="earliest of KEV dateAdded and first detection (directive text, default) "
        "or latest (schema metric)",
    )
    p.add_argument("--input-format", choices=["csv", "jsonl"], default=None, help="default: from file suffix")
    p.add_argument("-f", "--format", choices=["md", "csv", "json"], default="md", help="output format")
    p.add_argument("-o", "--out", type=Path, default=None, help="write here instead of stdout")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="kev-tier",
        description="BOD 26-04 Table 1 tiers and due dates for a vulnerability inventory, offline.",
    )
    ap.add_argument("--version", action="version", version=f"kev-tier {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assess", help="tier, due date and work queue for each finding")
    a.add_argument("--kev", type=Path, required=True, help="local KEV catalog JSON")
    a.add_argument(
        "--vulnrichment", type=Path, default=None, help="Vulnrichment directory, record or JSON list"
    )
    a.add_argument("--inventory", type=Path, required=True, help="findings, CSV or JSON Lines")
    a.add_argument(
        "--no-triage", action="store_true", help="leave the forensic triage steps out of the output"
    )
    _common(a)

    d = sub.add_parser("diff", help="which deadlines moved between two KEV catalogs and two inventories")
    d.add_argument("--old-kev", type=Path, required=True)
    d.add_argument("--new-kev", type=Path, required=True)
    d.add_argument("--old-inventory", type=Path, default=None)
    d.add_argument("--new-inventory", type=Path, default=None)
    d.add_argument("--inventory", type=Path, default=None, help="use one inventory for both sides")
    d.add_argument("--old-vulnrichment", type=Path, default=None)
    d.add_argument("--new-vulnrichment", type=Path, default=None)
    d.add_argument("--vulnrichment", type=Path, default=None, help="use one Vulnrichment copy for both sides")
    _common(d)

    f = sub.add_parser("fetch", help="download KEV or Vulnrichment records (the only networked command)")
    fsub = f.add_subparsers(dest="what", required=True)
    fk = fsub.add_parser("kev", help="download the KEV JSON feed")
    fk.add_argument("-o", "--out", type=Path, required=True)
    fv = fsub.add_parser("vulnrichment", help="download Vulnrichment records for some CVE IDs")
    fv.add_argument("-o", "--out", type=Path, required=True, help="directory; the repository layout is kept")
    fv.add_argument("--inventory", type=Path, default=None, help="take the CVE IDs from this inventory")
    fv.add_argument("--input-format", choices=["csv", "jsonl"], default=None)
    fv.add_argument("cves", nargs="*", metavar="CVE")

    t = sub.add_parser("table", help="print the transcribed Table 1")
    t.add_argument("-f", "--format", choices=["md", "json"], default="md")
    sub.add_parser("triage", help="print the forensic triage steps")
    return ap


def _emit(text: str, out: Path | None) -> None:
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")


def _vr(path: Path | None) -> Vulnrichment | None:
    return Vulnrichment.load(path) if path else None


def _meta(args: argparse.Namespace, kev: KevCatalog, as_of: dt.date) -> dict[str, Any]:
    return {
        "tool": f"kev-tier {__version__}",
        "as_of": as_of.isoformat(),
        "kev_catalog_version": kev.version,
        "unknown_policy": args.unknown,
        "clock": args.clock,
    }


def _assess(args: argparse.Namespace) -> int:
    as_of = args.as_of or dt.date.today()
    kev = KevCatalog.load(args.kev)
    inv = inventory.load(args.inventory, args.input_format)
    assessor = Assessor(kev, _vr(args.vulnrichment), Unknown(args.unknown), Clock(args.clock))
    items = assessor.assess_all(inv.findings, as_of)
    meta = _meta(args, kev, as_of)
    if args.format == "csv":
        text = report.to_csv(items)
    elif args.format == "json":
        text = report.to_json(items, inv.rejections, meta, not args.no_triage)
    else:
        text = report.to_markdown(items, inv.rejections, meta, not args.no_triage)
    _emit(text, args.out)
    for r in inv.rejections:
        print(f"kev-tier: rejected {r.where}: {r.reason}", file=sys.stderr)
    if inv.rejections:
        return EXIT_REJECTED
    return EXIT_FLAGGED if any(a.status == "overdue" for a in items) else EXIT_OK


def _diff(args: argparse.Namespace) -> int:
    as_of = args.as_of or dt.date.today()
    old_inv_path = args.old_inventory or args.inventory
    new_inv_path = args.new_inventory or args.inventory
    if old_inv_path is None or new_inv_path is None:
        raise InputError("diff needs --inventory, or both --old-inventory and --new-inventory")
    old_kev, new_kev = KevCatalog.load(args.old_kev), KevCatalog.load(args.new_kev)
    old_inv = inventory.load(old_inv_path, args.input_format)
    new_inv = inventory.load(new_inv_path, args.input_format)
    shared = _vr(args.vulnrichment)
    old_vr = _vr(args.old_vulnrichment) or shared
    new_vr = _vr(args.new_vulnrichment) or shared
    unknown, clock = Unknown(args.unknown), Clock(args.clock)
    old = Assessor(old_kev, old_vr, unknown, clock).assess_all(old_inv.findings, as_of)
    new = Assessor(new_kev, new_vr, unknown, clock).assess_all(new_inv.findings, as_of)
    changes = diff.compare(old, new)
    delta = diff.kev_delta(old_kev, new_kev)
    if args.format == "json":
        text = (
            json.dumps(
                {
                    "tool": f"kev-tier {__version__}",
                    "as_of": as_of.isoformat(),
                    "kev": delta,
                    "changes": [c.to_json() for c in changes],
                    "rejected_rows": [
                        {"side": side, "where": r.where, "reason": r.reason}
                        for side, inv in (("old", old_inv), ("new", new_inv))
                        for r in inv.rejections
                    ],
                },
                indent=2,
            )
            + "\n"
        )
    elif args.format == "csv":
        text = report.diff_csv(changes)
    else:
        text = diff.to_markdown(changes, delta, as_of)
    _emit(text, args.out)
    if old_inv.rejections or new_inv.rejections:
        return EXIT_REJECTED
    return EXIT_FLAGGED if any(c.kind == "shortened" for c in changes) else EXIT_OK


def _fetch(args: argparse.Namespace) -> int:
    if args.what == "kev":
        cat = fetch.fetch_kev(args.out)
        print(f"saved KEV catalog {cat.version} ({len(cat)} entries) to {args.out}")
        return EXIT_OK
    cves = list(args.cves)
    if args.inventory:
        cves += [f.cve for f in inventory.load(args.inventory, args.input_format).findings]
    if not cves:
        raise InputError("give CVE IDs or --inventory")
    saved, missing = fetch.fetch_vulnrichment(cves, args.out)
    print(f"saved {len(saved)} Vulnrichment records under {args.out}")
    for c in missing:
        print(f"not in Vulnrichment yet: {c}")
    return EXIT_OK


def _table(args: argparse.Namespace) -> int:
    if args.format == "json":
        rows = [
            {
                "row": r,
                "publicly_exposed": e,
                "in_kev": k,
                "automatable": a,
                "technical_impact": ti.value,
                "timeline": tier.value,
                "calendar_days": tier.days,
                "forensic_triage": tier.forensic_triage,
            }
            for r, e, k, a, ti, tier in ROWS
        ]
        sys.stdout.write(json.dumps(rows, indent=2) + "\n")
        return EXIT_OK

    def yn(b: bool) -> str:
        return "Yes" if b else "No"

    lines = [
        "| Row | Publicly Exposed | In the KEV | Automatable | Technical Impact | Timeline |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {r} | {yn(e)} | {yn(k)} | {yn(a)} | {ti.value.capitalize()} control | {tier.value} |"
        for r, e, k, a, ti, tier in ROWS
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "assess":
            return _assess(args)
        if args.cmd == "diff":
            return _diff(args)
        if args.cmd == "fetch":
            return _fetch(args)
        if args.cmd == "table":
            return _table(args)
        sys.stdout.write(triage.as_text() + "\n")
        return EXIT_OK
    except InputError as exc:
        print(f"kev-tier: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
