"""Date parsing. Table 1 counts calendar days, so everything is reduced to a date."""

from __future__ import annotations

import datetime as dt


def parse_date(value: str) -> dt.date:
    """Accept YYYY-MM-DD or an ISO 8601 timestamp.

    A timestamp with an offset is converted to UTC before its date is taken, so
    ``2026-12-09T23:30:00-08:00`` is 2026-12-10. A naive timestamp is taken as
    written. Raises ValueError on anything else.
    """
    s = value.strip()
    if not s:
        raise ValueError("empty date")
    if len(s) == 10:
        return dt.date.fromisoformat(s)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    stamp = dt.datetime.fromisoformat(s)
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone(dt.UTC)
    return stamp.date()
