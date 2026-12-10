"""Primary sources and the exact sentences the docs and code rely on.

Quotes are copied as published, curly quotes included (written as escapes).
``docs/sources.md`` says when and how each page was read.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    publisher: str
    date: str
    url: str


@dataclass(frozen=True)
class Quote:
    source: str
    text: str


SOURCES: dict[str, Source] = {
    "bod": Source(
        "bod",
        "BOD 26-04: Prioritizing Security Updates Based on Risk",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-06-10",
        "https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk",
    ),
    "table1": Source(
        "table1",
        "BOD 26-04 Table 1: Remediation Timelines (image)",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-06-10",
        "https://www.cisa.gov/sites/default/files/2026-06/BOD_26-04_Table_1_Remediation_Timelines_0.png",
    ),
    "figure": Source(
        "figure",
        "BOD 26-04 Remediation Timelines decision tree (image)",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-06-10",
        "https://www.cisa.gov/sites/default/files/2026-06/BOD_26-04_Graphic_Remediation_Timelines.png",
    ),
    "impl": Source(
        "impl",
        "BOD 26-04: Implementation Guidance for Prioritizing Security Updates Based on Risk",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-06-10",
        "https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk",
    ),
    "schema": Source(
        "schema",
        "BOD 26-04 Standardized Data Schema (XLSX)",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-08",
        "https://www.cisa.gov/sites/default/files/2026-08/bod-26-04-standardized-data-schema.xlsx",
    ),
    "alert": Source(
        "alert",
        "CISA Adds Six Known Exploited Vulnerabilities to Catalog",
        "Cybersecurity and Infrastructure Security Agency",
        "2026-12-09",
        "https://www.cisa.gov/news-events/alerts/2026/12/09/cisa-adds-six-known-exploited-vulnerabilities-catalog",
    ),
    "kev": Source(
        "kev",
        "Known Exploited Vulnerabilities Catalog (JSON feed)",
        "Cybersecurity and Infrastructure Security Agency",
        "catalogVersion 2026.12.10",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ),
    "vulnrichment": Source(
        "vulnrichment",
        "Vulnrichment",
        "Cybersecurity and Infrastructure Security Agency",
        "",
        "https://github.com/cisagov/vulnrichment",
    ),
}

Q: dict[str, Quote] = {
    "days": Quote("bod", "Days are calendar days."),
    "start": Quote("bod", "Whichever event occurs first starts the remediation timeline."),
    "dynamic": Quote("bod", "The timelines for each asset are dynamic as facts change."),
    "kev_shortens": Quote(
        "bod",
        "However, if CISA adds a vulnerability to the KEV that was not in the KEV, the timeline for action will shorten according to Table 1.",
    ),
    "any_yes": Quote(
        "bod",
        "If one such method finds that a system is publicly exposed, the value for the decision point should be set to Yes.",
    ),
    "upgrade": Quote(
        "bod",
        "Fix on system upgrade means that, unless conditions change as described in item (e) above, the vulnerability should be remediated the next time the vulnerable asset receives a scheduled major upgrade or rebuild.",
    ),
    "triage": Quote(
        "bod",
        "The text \u201c& forensic triage\u201d means that the agency must complete remediation or mitigation action within the timeline (three days) and carry out a forensic triage of the asset to assess whether the system is compromised.",
    ),
    "equivalent": Quote("bod", "Table 1 is equivalent to the following figure:"),
    "unknown_ssvc": Quote(
        "impl",
        "If \u201cAutomatable\u201d and \u201cTechnical Impact\u201d information items about a CVE ID are not available and the CVE ID is not in the KEV Catalog, CISA will treat its values as \u201cno\u201d and \u201ctotal,\u201d respectively, until CISA or a third party provides metadata about the CVE ID.",
    ),
    "always_vr": Quote(
        "impl", "CISA will always provide the Vulnrichment data for a CVE ID listed in the KEV Catalog."
    ),
    "triage_timeline": Quote("impl", "the specific timeline below is not required."),
    "triage_scope": Quote("impl", "do not collect data beyond the incident/alert scope"),
    "containment": Quote("impl", "Premature containment can destroy vital evidence."),
    "shorter": Quote("impl", "Agencies with a lower tolerance for this risk may set shorter timelines."),
    "encourage": Quote(
        "alert",
        "While BOD 26-04 applies only to FCEB agencies, CISA encourages all organizations to adopt risk-based vulnerability management and prioritize remediation of KEV Catalog vulnerabilities.",
    ),
    "more_recent": Quote(
        "schema",
        "the more recent date of either (a) the first detection of the vulnerability, or (b) the addition of the relevant CVE to the KEV catalog.",
    ),
}
