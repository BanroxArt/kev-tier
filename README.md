# kev-tier

Remediation deadlines under CISA's BOD 26-04 for every CVE finding in a scan or asset inventory. kev-tier reads your findings export (CSV or JSON Lines), a local copy of the KEV catalog and, optionally, a local copy of CISA's Vulnrichment records. For each finding it works out the four Table 1 decision points and records where each value came from, then gives the Table 1 row and tier, the clock start, the due date, and the days left (or how many days overdue) as of a date you choose. Findings that need forensic triage are flagged and come with the triage steps. The output is a work queue as Markdown, CSV or JSON. A `diff` command compares two KEV catalog versions and two inventory snapshots and shows which deadlines moved in or out, and why.

Built and maintained by Art Akopian, CEO of Banrox (https://banrox.com).

> **Engineering checklist, not legal advice.** BOD 26-04 binds Federal Civilian Executive Branch agencies only. Outside that, it is a published, reasoned patch-SLA policy that any organisation can choose to adopt, and CISA encourages that. We found no source requiring banks, credit unions or fintechs to follow it, and running this tool does not make anyone compliant with anything. Tested on synthetic data only: asset IDs in the tests and examples are made up. CVE IDs, KEV entries and Vulnrichment records are real public data (KEV and Vulnrichment are published under CC0 1.0).

## Why

BOD 26-04, "Prioritizing Security Updates Based on Risk", was issued on June 10, 2026. It revokes BOD 22-01 and BOD 19-02. BOD 22-01 already gave each KEV entry its own due date, listed in the catalog. BOD 26-04 goes further and sets the deadline per asset and finding, from Table 1's four decision points: is the asset publicly exposed, is the CVE in the KEV, is it automatable by an adversary, and is the technical impact total or partial. Phase III (remediate each vulnerability no later than the Table 1 timelines, and continuously tag externally reachable assets) is due "within 180 days of issuance". The directive gives that as a period from June 10, 2026, not as a calendar date.

Three details make this harder to do by hand than it looks:

- Table 1 is published only as an image. The directive says "Table 1 is equivalent to the following figure:" and shows a decision tree, also as an image. There is no machine-readable copy on the directive page.
- The clock is per asset. "Whichever event occurs first starts the remediation timeline": the KEV listing, or the first time you detected the CVE on that asset.
- Deadlines move. "The timelines for each asset are dynamic as facts change." Taking a system off the internet changes Publicly Exposed from Yes to No and pushes the deadline out; "However, if CISA adds a vulnerability to the KEV that was not in the KEV, the timeline for action will shorten according to Table 1."

On December 9, 2026 CISA added six CVEs to the KEV catalog, among them CVE-2026-145717 (F5 BIG-IP APM, eval injection) and CVE-2026-131530 (Cisco Secure Email Gateway). KEV catalog version 2026.12.10 added three more the next day: JetBrains TeamCity (CVE-2026-136858), Fortinet FortiAnalyzer and FortiManager (CVE-2026-147577), and Palo Alto PAN-OS (CVE-2026-0342). Remote-access gateways, mail gateways and firewalls are internet-facing by design, and banks run all three. Under Table 1 a KEV-listed CVE with total technical impact on an exposed asset is three days and forensic triage, whatever the automatable value.

CISA's alert for the December 9 additions says: "While BOD 26-04 applies only to FCEB agencies, CISA encourages all organizations to adopt risk-based vulnerability management and prioritize remediation of KEV Catalog vulnerabilities."

Who this is for:

- A vulnerability management lead who wants a patch SLA written down in someone else's words, with a reason for every deadline that an auditor or examiner can follow.
- An infrastructure team that has to decide on the day of a KEV addition which edge devices need forensic triage, not only a patch.
- A security engineer reconciling a scanner's due dates with what the directive's table actually says.

## Table 1

Transcribed from the 1530x886 original of `BOD_26-04_Table_1_Remediation_Timelines_0.png`, and checked leaf by leaf against `BOD_26-04_Graphic_Remediation_Timelines.png`. `kev-tier table` prints it; `tests/test_table.py` checks all 16 rows against a second, independent transcription.

| Row | Publicly Exposed | In the KEV | Automatable | Technical Impact | Timeline (calendar days) |
|---|---|---|---|---|---|
| 1 | Yes | Yes | Yes | Total control | 3 days & forensic triage |
| 2 | Yes | Yes | Yes | Partial control | 3 days |
| 3 | Yes | Yes | No | Total control | 3 days & forensic triage |
| 4 | Yes | Yes | No | Partial control | 14 days |
| 5 | Yes | No | Yes | Total control | 3 days |
| 6 | Yes | No | Yes | Partial control | 14 days |
| 7 | Yes | No | No | Total control | 14 days |
| 8 | Yes | No | No | Partial control | 60 days |
| 9 | No | Yes | Yes | Total control | 3 days & forensic triage |
| 10 | No | Yes | Yes | Partial control | 14 days |
| 11 | No | Yes | No | Total control | 14 days |
| 12 | No | Yes | No | Partial control | 14 days |
| 13 | No | No | Yes | Total control | 60 days |
| 14 | No | No | Yes | Partial control | 60 days |
| 15 | No | No | No | Total control | Fix on system upgrade |
| 16 | No | No | No | Partial control | Fix on system upgrade |

Properties the tests hold the table to:

- Moving any single decision point toward risk (No to Yes, Partial to Total) never gives a later tier. All 32 single flips were checked by hand against the image, then by an exhaustive test and a Hypothesis property over the product order. It is not strict. Seven flips keep the tier: rows 9 to 1 and 12 to 4 (exposure), 3 to 1 and 12 to 10 (automatable), 12 to 11, 14 to 13 and 16 to 15 (technical impact).
- Forensic triage appears on rows 1, 3 and 9 only, all KEV-listed with total control.
- The KEV half of the table only produces 3 days with triage, 3 days, or 14 days. Every entry in KEV catalog 2026.12.10 added since June 10, 2026 has a `dueDate` of `dateAdded` plus 3 or 14 days, and `forensicTriage: Yes` only with 3 days, which fits.

## Install and run

```sh
pip install -e .                      # Python 3.11+, standard library only

# Only this command touches the network, and only when you run it.
kev-tier fetch kev -o kev.json
kev-tier fetch vulnrichment -o vulnrichment/ --inventory findings.csv

kev-tier assess --kev kev.json --vulnrichment vulnrichment/ --inventory findings.csv --as-of 2026-12-10
kev-tier assess ... -f csv -o queue.csv
kev-tier assess ... -f json -o queue.json

kev-tier diff --old-kev kev-2026.12.09.json --new-kev kev.json \
  --old-inventory findings-yesterday.csv --new-inventory findings.csv --vulnrichment vulnrichment/

kev-tier table        # Table 1 as transcribed
kev-tier triage       # the forensic triage steps
```

Exit codes: `0` nothing overdue (for `diff`: no deadline moved in); `2` at least one finding overdue (for `diff`: at least one deadline moved in); `4` some input rows were rejected (the output is still written, and each rejected row is printed to stderr with its file and line); `1` a file could not be used at all.

`examples/` has a synthetic inventory and the output of `assess` and `diff` against the test fixtures.

## Input

One row per CVE on an asset. Column names are matched without regard to case. The field names from CISA's BOD 26-04 Standardized Data Schema are accepted as aliases, so a CDM-shaped export can go in unchanged.

| column | required | aliases | meaning |
|---|---|---|---|
| `asset_id` | yes | `host.id`, `host_id`, `asset` | any stable asset identifier |
| `cve` | yes | `vulnerability_finding.cve.id`, `cve_id` | `CVE-YYYY-NNNN...` |
| `first_detected` | yes | `vulnerability_finding.first_found_date`, `first_found` | `YYYY-MM-DD` or ISO 8601; a timestamp with an offset is converted to UTC before the date is taken |
| `publicly_exposed` | no | `host.exposed_to_internet`, `exposed` | yes/no/true/false/1/0/public/internal; blank or `unknown` means unknown |
| `automatable` | no | `vulnerability_finding.cve.ssvc.automatable` | override for the Vulnrichment value |
| `technical_impact` | no | `vulnerability_finding.cve.ssvc.technical_impact` | `total` or `partial`, override |
| `next_upgrade` | no | `next_upgrade_date` | date of the next scheduled major upgrade or rebuild |
| `ip` | no | `host.interface.ip` | used only by the `cisa` unknown policy |
| `asset_type` | no | `host.category` | used only by the `cisa` unknown policy |

A row that cannot be read (bad CVE ID, impossible date, a yes/no column holding something else, wrong column count, empty asset or detection date) is rejected with its file and line, never guessed at. Two rows for the same asset and CVE, for example from two scanners, are merged: the earlier detection date wins because that is when the clock started, and exposure is Yes if any row says Yes, because the directive says "If one such method finds that a system is publicly exposed, the value for the decision point should be set to Yes." Disagreeing overrides resolve to the riskier value and leave a note.

## How each decision point is set

Each value in the output carries a `source` string.

- **In the KEV** comes only from the KEV catalog you load: listed or not, with the catalog version and `dateAdded`. The `Exploitation` value in a Vulnrichment record is not used for this. It is a separate SSVC point and can lag a KEV addition; the three Vulnrichment records in the test fixtures all say `none` for CVEs that are now in the catalog.
- **Automatable** and **Technical Impact**: an override in the inventory wins, and if it disagrees with CISA's published value the finding is flagged `*_override_differs` and the source names CISA's value. Otherwise the newest SSVC block in the `CISA-ADP` container of the CVE's Vulnrichment record. Other ADP containers are ignored.
- **Publicly Exposed** comes from the inventory. Neither CISA nor kev-tier can know it for you.

Values nobody supplied are resolved by a policy you choose, shown with a `?` in Markdown, marked `unknown: true` in JSON, and flagged:

- `--unknown conservative` (default): exposure Yes, Automatable Yes, Technical Impact Total. An unknown can only bring a deadline in. A Hypothesis test checks that the conservative tier is never later than the tier for any filled-in value.
- `--unknown cisa`: what the Implementation Guidance says CISA does when information is missing. For exposure, a publicly routable IP or an asset type of network means public, otherwise internal. CISA's third step, its own view of whether the software is generally public-facing, cannot be reproduced offline, so a KEV-listed CVE with unknown exposure stays Yes. For a CVE not in the KEV: "If "Automatable" and "Technical Impact" information items about a CVE ID are not available and the CVE ID is not in the KEV Catalog, CISA will treat its values as "no" and "total," respectively, until CISA or a third party provides metadata about the CVE ID."

For a KEV-listed CVE the guidance also says "CISA will always provide the Vulnrichment data for a CVE ID listed in the KEV Catalog." If a KEV-listed CVE has no record loaded, either your local copy is out of date or CISA has not published the record yet. Under either policy it is resolved conservatively and flagged `kev_without_vulnrichment`. Run `kev-tier fetch vulnrichment` again; on the morning of December 10, 2026 (Pacific time) the records for CVE-2026-145717, CVE-2026-131530 and CVE-2026-144435 were not yet in the repository.

## Clock start and due date

"Days are calendar days." The due date is the clock start plus 3, 14 or 60 days. For fix-on-upgrade it is the `next_upgrade` date if you gave one; without one the status is `upgrade` and there is no date. The directive: "Fix on system upgrade means that, unless conditions change as described in item (e) above, the vulnerability should be remediated the next time the vulnerable asset receives a scheduled major upgrade or rebuild."

Status as of `--as-of`: `overdue` when the due date has passed, `due_today` on the day, otherwise `open`. `days_left` is due minus as-of, negative when overdue.

By default the clock starts at the earlier of the KEV `dateAdded` and `first_detected`, as the directive says. Read literally, a CVE you detected weeks ago that CISA lists today can be overdue on the day it is listed: a TeamCity finding detected on November 30 and listed on December 10 at three days was due December 3. kev-tier keeps that result and flags it `due_before_kev_addition`. CISA's Standardized Data Schema (August 2026) defines a `remediation_days` reporting metric differently: from "the more recent date of either (a) the first detection of the vulnerability, or (b) the addition of the relevant CVE to the KEV catalog." That is a metric definition for reporting, not a statement about when the directive's timeline starts. CISA has not said whether the directive text or the schema definition governs the clock start where the two differ. `--clock latest` applies the schema's reading and flags every finding it changes with `clock_latest_mode`. The default stays with the directive's text.

The KEV catalog's own `dueDate` and `forensicTriage` are reported next to the computed values. CISA computes those per CVE from its own exposure view; Table 1 is applied per asset. When they differ for an entry added since the directive, the finding is flagged `kev_triage_differs`. That is expected for an internal asset: CVE-2026-52910 (Linux kernel, automatable no, total) is three days with triage in the catalog and 14 days (row 11) on an internal host.

## Forensic triage

"The text "& forensic triage" means that the agency must complete remediation or mitigation action within the timeline (three days) and carry out a forensic triage of the asset to assess whether the system is compromised." Rows 1, 3 and 9 set `forensic_triage: true`, and the Markdown and JSON output include the six steps from the Implementation Guidance, paraphrased: scoping, preserving and collecting evidence, critical patching and stabilization, containment, triage analysis, and the escalation decision, each with the guidance's target window. The guidance says of those windows that "the specific timeline below is not required."; an adequate triage is what is required. Where a KEV entry's notes carry CVE-specific triage guidance, the guidance says to follow that, and the notes are included in the JSON output.

The step that matters most on a three-day clock is the order: collect evidence before patching, because patching and premature containment destroy artefacts ("Premature containment can destroy vital evidence.").

## diff

`kev-tier diff` runs the same assessment twice at one as-of date, old catalog with old inventory and new catalog with new inventory, and matches findings by asset and CVE. Each finding is `shortened`, `lengthened`, `unchanged`, `new_finding` or `gone`, with the reasons: which decision point changed and from what source, the Table 1 row before and after, a clock start change, or a new upgrade date. The KEV section lists CVEs added, removed, or with a changed `dateAdded` between the two catalog versions. Use `--inventory` (or `--vulnrichment`) once to hold that input constant.

With the test fixtures (a trimmed KEV 2026.12.10 copy, `kev-2026.12.10.json`, and the derived `kev-2026.12.09.json`, which is not a copy of the real December 9 catalog; see `docs/sources.md`), plus the two synthetic inventories: the TeamCity finding goes from row 13 (60 days) to row 9 (3 days and triage) because CVE-2026-136858 entered the KEV. The PAN-OS finding goes from row 8 to row 4. The Linux host taken off the internet goes from row 3 (3 days and triage) to row 11 (14 days).

## Flags

| flag | meaning |
|---|---|
| `exposure_unknown`, `automatable_unknown`, `technical_impact_unknown` | nobody supplied it; the policy chose |
| `kev_without_vulnrichment` | KEV-listed CVE with no CISA-ADP SSVC block loaded |
| `automatable_override_differs`, `technical_impact_override_differs` | the inventory overrides CISA's published value |
| `due_before_kev_addition` | detected before the listing; with the earliest clock the deadline passed before CISA listed it |
| `kev_triage_differs` | the catalog's `forensicTriage` differs from this asset's Table 1 row (entries added since June 10, 2026 only) |
| `upgrade_date_unknown` | fix on system upgrade, no `next_upgrade` given |
| `detected_after_as_of` | `first_detected` is after `--as-of` |
| `clock_latest_mode` | `--clock latest` moved the clock start |

## What it does not do

- It does not scan anything or decide exposure. Publicly Exposed is your call, made from your own attack surface data.
- It does not track remediation. A finding that is fixed should drop out of the next inventory; `diff` reports it as `gone`.
- It does not know your next upgrade dates unless you put them in.
- It answers "by when", not "how". Mitigation choice is between you and the vendor advisory.
- Deadlines are dates, not times. Table 1 counts calendar days, and an ISO timestamp is reduced to its UTC date.
- Agencies may patch faster than Table 1; the guidance says "Agencies with a lower tolerance for this risk may set shorter timelines." kev-tier gives the outer limit only.
- It does not cover vulnerabilities without a CVE ID, such as configuration weaknesses. The directive's table is about CVEs.

## Layout

| file | what |
|---|---|
| `table.py` | Table 1 rows, tiers, lookup |
| `kev.py` | KEV catalog loader |
| `vulnrichment.py` | CISA-ADP SSVC values from CVE JSON 5 records |
| `inventory.py` | CSV and JSON Lines findings, aliases, merging, rejections |
| `assess.py` | decision points with provenance, unknown policies, clock, due dates |
| `triage.py` | forensic triage steps, paraphrased |
| `diff.py` | timeline changes between two runs |
| `report.py` | Markdown, CSV and JSON output |
| `fetch.py` | the only network code: KEV feed and Vulnrichment records |
| `sources.py` | sources and the exact quotes |

Standard library only, Python 3.11+. Sources and access dates are in `docs/sources.md`.

## Licence

MIT. Copyright (c) 2026 Banrox Inc.
