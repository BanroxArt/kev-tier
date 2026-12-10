# Examples

Synthetic inventories (asset IDs are made up; CVE IDs are real KEV and non-KEV entries) run against the test fixtures in `tests/data/`. `kev-2026.12.10.json` is a trimmed copy of KEV catalog 2026.12.10 (11 of 1,824 entries). `kev-2026.12.09.json` is derived from it and is not a copy of the real December 9 catalog.

```sh
kev-tier assess --kev tests/data/kev-2026.12.10.json --vulnrichment tests/data/vulnrichment \
  --inventory examples/inventory.csv --as-of 2026-12-10 -o examples/assess.md
kev-tier diff --old-kev tests/data/kev-2026.12.09.json --new-kev tests/data/kev-2026.12.10.json \
  --old-inventory examples/inventory-previous.csv --new-inventory examples/inventory.csv \
  --vulnrichment tests/data/vulnrichment --as-of 2026-12-10 -o examples/diff.md
```

- `assess.md`, `assess.csv`: the work queue. Three findings are overdue: the 2021 Accellion FTA CVE (KEV-listed since 2021-11-03), the TeamCity finding detected before its KEV listing, and `dev-vm-44`, whose unknown values the conservative policy resolved to row 5.
- `diff.md`: the TeamCity and PAN-OS deadlines move in because both CVEs entered the KEV on December 10; the Linux host's deadline moves out because it was taken off the internet.
