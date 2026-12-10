"""Download the KEV feed and Vulnrichment records. Runs only from ``kev-tier fetch``.

Nothing else in the package touches the network. Each download is parsed
before it is written, and written through a temporary file, so a failed or
truncated download never replaces a good local copy.
"""

from __future__ import annotations

import json
import os
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from . import __version__
from .errors import InputError
from .kev import FEED_URL, KevCatalog, normalize_cve
from .vulnrichment import parse_record

VULNRICHMENT_RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
KEV_MAX_BYTES = 64 * 1024 * 1024
RECORD_MAX_BYTES = 8 * 1024 * 1024
TIMEOUT = 30.0

Opener = Callable[[urllib.request.Request, float], Any]


def _default_open(req: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(req, timeout=timeout)


def vulnrichment_path(cve: str) -> str:
    """Repository path of a CVE record: CVE-2026-145717 -> 2026/145xxx/CVE-2026-145717.json."""
    c = normalize_cve(cve)
    _, year, num = c.split("-")
    return f"{year}/{int(num) // 1000}xxx/{c}.json"


def _get(url: str, limit: int, opener: Opener | None) -> bytes | None:
    opener = opener or _default_open
    req = urllib.request.Request(url, headers={"User-Agent": f"kev-tier/{__version__}"})
    try:
        with opener(req, TIMEOUT) as resp:
            body: bytes = resp.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise InputError(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise InputError(f"{url}: {exc}") from exc
    if len(body) > limit:
        raise InputError(f"{url}: response larger than {limit} bytes")
    return body


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def fetch_kev(out: Path, url: str = FEED_URL, opener: Opener | None = None) -> KevCatalog:
    body = _get(url, KEV_MAX_BYTES, opener)
    if body is None:
        raise InputError(f"{url}: HTTP 404")
    try:
        cat = KevCatalog.from_json(json.loads(body), url)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise InputError(f"{url}: not JSON: {exc}") from exc
    _write(out, body)
    return cat


def fetch_vulnrichment(
    cves: Iterable[str], out_dir: Path, base: str = VULNRICHMENT_RAW, opener: Opener | None = None
) -> tuple[list[str], list[str]]:
    """Fetch one record per CVE into ``out_dir`` using the repository layout. Returns (saved, not_found)."""
    saved: list[str] = []
    missing: list[str] = []
    for cve in sorted({normalize_cve(c) for c in cves}):
        rel = vulnrichment_path(cve)
        body = _get(f"{base}/{rel}", RECORD_MAX_BYTES, opener)
        if body is None:
            missing.append(cve)
            continue
        try:
            parse_record(json.loads(body), rel)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise InputError(f"{rel}: not JSON: {exc}") from exc
        _write(out_dir / rel, body)
        saved.append(cve)
    return saved, missing
