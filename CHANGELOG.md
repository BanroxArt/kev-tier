# Changelog

## 0.1.0 – 2026-12-10

- BOD 26-04 Table 1 transcribed from CISA's image, all 16 rows, checked against the decision-tree figure. `kev-tier table` prints it.
- `assess`: the four decision points per finding, each with its source; Table 1 row and tier; clock start, due date, days left and status as of a given date; forensic triage flag and the six triage steps from the Implementation Guidance, paraphrased. Output as Markdown, CSV or JSON.
- Unknown values: `--unknown conservative` (default; unknown can only bring a deadline in) or `--unknown cisa` (CISA's stated handling of missing data). Every unknown is flagged.
- Clock: `--clock earliest` (directive text, default) or `--clock latest` (the Standardized Data Schema's `remediation_days` reporting metric definition). CISA has not said which governs where they differ. Findings whose deadline fell before their KEV listing are flagged `due_before_kev_addition`.
- KEV catalog `dueDate` and `forensicTriage` are reported next to the per-asset result; a difference on an entry added since June 10, 2026 is flagged `kev_triage_differs`.
- Inventory: CSV, TSV or JSON Lines; Standardized Data Schema field names as aliases; duplicate rows merged (earliest detection, any Yes for exposure, riskier override); bad rows rejected with file and line.
- `diff`: two KEV catalogs and two inventories; each finding shortened, lengthened, unchanged, new or gone, with the decision point, row, clock or upgrade date that moved it.
- `fetch`: the KEV feed and Vulnrichment records, only when run; parsed before writing, written atomically, size-capped.
- Tests: every Table 1 row against a second transcription, all 32 single-point flips and a Hypothesis property for monotonicity, KEV due dates against the table, calendar arithmetic over leap years and year ends, malformed catalogs, records and inventories, CLI exit codes, fetch with a fake opener.
