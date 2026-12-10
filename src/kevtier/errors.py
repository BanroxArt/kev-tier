"""Exceptions raised on input that cannot be used."""

from __future__ import annotations


class InputError(ValueError):
    """A file or record is malformed. The message names the file and, where known, the line."""
