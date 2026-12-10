# Sources

Every page below was read on December 10, 2026 between about 9:04 and 9:20 AM PT, with a plain HTTPS GET from our build machine; each returned HTTP 200. The exact sentences the code and README rely on are in `src/kevtier/sources.py`, curly quotes as published, and were checked against the saved copies.

## The directive

- **BOD 26-04: Prioritizing Security Updates Based on Risk.** Cybersecurity and Infrastructure Security Agency, June 10, 2026.
  https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
  The four decision points and their definitions, the Phase I to III required actions (Phase III within 180 days of issuance), Appendix A, and the rules under Table 1: calendar days; remediation means the vulnerability is eliminated by patching, decommissioning or another action; "& forensic triage"; timelines are dynamic (removing internet exposure moves the deadline out, a new KEV addition shortens it); the clock starts at whichever comes first of the KEV addition or detection on the asset; fix on system upgrade; Publicly Exposed is Yes if any discovery method says so; Automatable and Technical Impact as defined by Vulnrichment and CERTCC/SSVC.

- **BOD 26-04 Table 1: Remediation Timelines.** Image, 1530x886 PNG.
  https://www.cisa.gov/sites/default/files/2026-06/BOD_26-04_Table_1_Remediation_Timelines_0.png
  The 16 rows in `src/kevtier/table.py` and the README were transcribed from this file by reading the image. The 1024x593 derivative the directive page embeds (`/sites/default/files/styles/large/public/2026-06/...`) has the same content.

- **BOD 26-04 Remediation Timelines figure.** Image, 4300x2800 JPEG (served with a `.png` name).
  https://www.cisa.gov/sites/default/files/2026-06/BOD_26-04_Graphic_Remediation_Timelines.png
  The decision tree the directive says is equivalent to Table 1. All 16 leaves agree with the table.

- **BOD 26-04: Implementation Guidance for Prioritizing Security Updates Based on Risk.** CISA, June 10, 2026.
  https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk
  The six forensic triage steps and their target windows (paraphrased in `src/kevtier/triage.py`); the note that those windows are recommended practice; CISA's best-effort exposure logic and its "no" and "total" defaults for missing Automatable and Technical Impact on non-KEV CVEs; that CISA always provides Vulnrichment data for KEV-listed CVEs; that agencies may set shorter timelines.

- **BOD 26-04 Standardized Data Schema.** CISA, XLSX, August 2026 (from the URL path).
  https://www.cisa.gov/sites/default/files/2026-08/bod-26-04-standardized-data-schema.xlsx
  Field names accepted as input aliases (`host.id`, `host.exposed_to_internet`, `vulnerability_finding.cve.id`, `vulnerability_finding.first_found_date`, `vulnerability_finding.cve.ssvc.automatable`, `vulnerability_finding.cve.ssvc.technical_impact`, `host.interface.ip`, `host.category`), the `remediation_timeline.total_length` labels, and the `remediation_days` reporting metric definition, which measures from the more recent of first detection and KEV addition. `--clock latest` applies that metric's reading; the schema does not say it overrides the directive's clock start.

## The trigger

- **CISA Adds Six Known Exploited Vulnerabilities to Catalog.** CISA alert, December 9, 2026.
  https://www.cisa.gov/news-events/alerts/2026/12/09/cisa-adds-six-known-exploited-vulnerabilities-catalog
  CVE-2026-23871 (WhatsApp), CVE-2026-52910 (Linux kernel), CVE-2026-131530 (Cisco Secure Email Gateway), CVE-2026-142748 (.NET Framework), CVE-2026-144435 (F5 AI Guardrails and Red Team), CVE-2026-145717 (F5 BIG-IP APM). The alert's sentence that BOD 26-04 applies only to FCEB agencies and that CISA encourages all organizations to adopt risk-based vulnerability management.

## Data

- **Known Exploited Vulnerabilities Catalog, JSON feed.** CISA. Read as `catalogVersion` 2026.12.10, `dateReleased` 2026-12-10T16:22:50Z (8:22 AM PT), 1,824 entries.
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  Licence: CC0 1.0 (LICENSE file of github.com/cisagov/kev-data). `tests/data/kev-2026.12.10.json` holds 11 entries copied unchanged from this version. `tests/data/kev-2026.12.09.json` is the same file without the three entries added on December 10 and with `catalogVersion` set to 2026.12.09 and `dateReleased` set to 2026-12-09T00:00:00.000Z. It is a derived, trimmed fixture that stands in for the previous day's catalog; it is not a copy of the real December 9 catalog, and its header fields were not taken from that release. Neither fixture is a full catalog: the real 2026.12.10 feed has 1,824 entries. Every entry in 2026.12.10 added since June 10, 2026 has `dueDate` minus `dateAdded` of 3 days (134 with `forensicTriage: Yes`, 28 with No) or 14 days (45, all No).

- **Vulnrichment.** CISA, GitHub repository.
  https://github.com/cisagov/vulnrichment
  Licence: CC0 1.0 (the repository's LICENSE file). Records are CVE JSON 5 files at `<year>/<n>xxx/CVE-<year>-<number>.json`; CISA's SSVC decision points are in the ADP container with `providerMetadata.shortName` `CISA-ADP`, as a metric of `type: ssvc` (version 2.0.3, the CISA Coordinator tree, per the README). `tests/data/vulnrichment/` holds the unchanged records for CVE-2026-23871, CVE-2026-52910 and CVE-2026-142748 from the `develop` branch. The records for CVE-2026-145717, CVE-2026-131530 and CVE-2026-144435 returned HTTP 404 at about 9:15 AM PT on December 10, 2026, although their `145xxx`, `131xxx` and `144xxx` directories exist.

## Cross-check only

- **Operationalize CISA BOD 26-04 with Tenable One Exposure Management.** Tenable blog, June 17, 2026 (date from the search listing).
  https://www.tenable.com/blog/cisa-bod-26-04-tenable-helps-federal-agencies-comply
  Read at about 9:20 AM PT on December 10, 2026, only to check the transcription. It points to "Table 1 rows 1, 3, and 9" for forensic triage, which agrees. Its gloss ("CVEs that are both on the KEV and yield total system control") leaves out row 11 (internal, KEV, not automatable, total: 14 days, no triage), so the table image is the only source the package uses.
