"""Forensic triage steps, paraphrased from the BOD 26-04 Implementation Guidance.

The guidance gives six steps with target windows counted from the KEV addition.
It says the windows are recommended practice and that what the directive
requires is an adequate forensic triage; where a KEV entry carries its own
triage notes, those take precedence. Only short phrases are quoted; the quoted
text is listed in ``sources.QUOTES`` and checked against a saved copy.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    number: int
    title: str
    window: str
    actions: tuple[str, ...]


STEPS: tuple[Step, ...] = (
    Step(
        1,
        "Scoping",
        "first 2 hours after the KEV addition",
        (
            "Confirm the CVE is on in-scope assets and that the finding lands in the "
            "3-day forensic triage tier.",
            "Stand up the triage team and pull in whoever else is needed.",
            "Bound the affected systems, services and network segments.",
            "Open an out-of-band channel for the response that does not ride on infrastructure "
            "that may be compromised.",
        ),
    ),
    Step(
        2,
        "Preserve and collect evidence",
        "2 to 24 hours",
        (
            "Capture volatile state first: memory, caches, registry, live connections.",
            "Where you can, do not change or patch a system until its evidence is collected.",
            "Then collect less volatile and on-disk data from the affected systems.",
            "Stay inside the alert scope; the guidance says "
            "\u201cdo not collect data beyond the incident/alert scope\u201d.",
            "Keep an evidence log: item, source system, date and time, collector.",
        ),
    ),
    Step(
        3,
        "Critical patching and stabilization",
        "2 to 24 hours",
        (
            "Once evidence is in hand, apply the available critical patches; patching can destroy artifacts.",
            "Work with system owners to stabilize business services the patch disturbs.",
        ),
    ),
    Step(
        4,
        "Contain and control",
        "6 to 24 hours",
        (
            "Start containment after the first evidence pass, coordinated with collection and patching "
            "(\u201cPremature containment can destroy vital evidence.\u201d).",
            "Contain without tipping off the intruder, who may otherwise dig in or cover tracks.",
            "Isolate affected and suspected systems and infrastructure, and write down what was isolated.",
        ),
    ),
    Step(
        5,
        "Triage analysis",
        "24 to 48 hours",
        (
            "Look for, and record evidence of: unauthorized access to systems, accounts or data; "
            "attacker presence; lateral movement; persistence; data staging or exfiltration.",
            "Verify each indicator of compromise and check whether it appears elsewhere in the environment.",
            "Document every analysis step.",
        ),
    ),
    Step(
        6,
        "Escalation decision",
        "48 to 72 hours",
        (
            "Write a forensic triage report: incident timeline, actions taken, technical findings as "
            "who/what/where/when, containment and mitigation so far, recommended next steps.",
            "No evidence of compromise: raise monitoring and finish remediation.",
            "Compromise suspected: keep working the indicators and decide the escalation "
            "path to incident response.",
            "Compromise confirmed: move to full incident response under your own incident and "
            "notification procedures. (The guidance sends federal agencies to CISA's "
            "Incident Reporting System.)",
        ),
    ),
)


def as_text(kev_notes: str = "") -> str:
    lines = [
        "Forensic triage (BOD 26-04 Implementation Guidance, paraphrased).",
        "Windows are counted from the KEV addition and are the guidance's recommended targets; "
        "the requirement is an adequate triage.",
    ]
    if kev_notes:
        lines.append(f"KEV entry notes (follow any CVE-specific triage guidance here first): {kev_notes}")
    for s in STEPS:
        lines.append(f"{s.number}. {s.title} ({s.window})")
        lines.extend(f"   - {a}" for a in s.actions)
    return "\n".join(lines)


def as_json() -> list[dict[str, object]]:
    return [
        {"step": s.number, "title": s.title, "window": s.window, "actions": list(s.actions)} for s in STEPS
    ]
