# Contributing

Useful contributions:

- A Table 1 row that disagrees with CISA's image or figure, with the row number and a link to the image you read. If CISA revises the table, a pull request with the new image's URL and its capture date.
- Column aliases for other scanner or asset-inventory exports, with the export's documented field names.
- Cases where the `cisa` unknown policy differs from what the Implementation Guidance says, with the sentence.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- No network calls outside `fetch.py`, and none in tests.
- Synthetic data only in tests and examples. Asset IDs are made up. Public CVE IDs and unchanged KEV or Vulnrichment records are fine; never commit a real organisation's inventory or scan output.
