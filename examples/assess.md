# BOD 26-04 work queue

As of 2026-12-10. KEV catalog 2026.12.10. Unknown values: conservative policy. Clock: earliest.

10 findings: 7 open, 3 overdue. 5 need forensic triage. 3 rest on at least one unknown value.

| Status | Due | Days left | Tier | Row | Asset | CVE | Exp | KEV | Auto | Impact | Flags |
|---|---|---|---|---|---|---|---|---|---|---|---|
| overdue | 2021-11-06 | -1860 | 3 days & forensic triage | 9 | legacy-fta-01 | CVE-2021-27104 | no | yes | yes? | total? | automatable_unknown, kev_without_vulnrichment, technical_impact_unknown |
| overdue | 2026-12-03 | -7 | 3 days & forensic triage | 9 | build-ci-01 | CVE-2026-136858 | no | yes | yes | total | due_before_kev_addition |
| overdue | 2026-12-05 | -5 | 3 days | 5 | dev-vm-44 | CVE-2024-3094 | yes? | no | yes? | total? | exposure_unknown, automatable_unknown, technical_impact_unknown |
| open | 2026-12-12 | 2 | 3 days & forensic triage | 1 | edge-apm-01 | CVE-2026-145717 | yes | yes | yes | total |  |
| open | 2026-12-12 | 2 | 3 days & forensic triage | 1 | edge-apm-02 | CVE-2026-145717 | yes | yes | yes | total |  |
| open | 2026-12-12 | 2 | 3 days & forensic triage | 1 | mail-gw-01 | CVE-2026-131530 | yes | yes | yes? | total? | automatable_unknown, kev_without_vulnrichment, technical_impact_unknown |
| open | 2026-12-15 | 5 | 14 days | 4 | vpn-fw-01 | CVE-2026-0342 | yes | yes | no | partial |  |
| open | 2026-12-23 | 13 | 14 days | 11 | k8s-node-12 | CVE-2026-52910 | no | yes | no | total | kev_triage_differs |
| open | 2026-12-23 | 13 | 14 days | 12 | mdm-dev-031 | CVE-2026-23871 | no | yes | no | partial |  |
| open | 2027-03-15 | 95 | Fix on system upgrade | 15 | bastion-02 | CVE-2024-6387 | no | no | no | total |  |

A `?` after a value means nobody supplied it and the policy above chose it.

## Forensic triage

```
Forensic triage (BOD 26-04 Implementation Guidance, paraphrased).
Windows are counted from the KEV addition and are the guidance's recommended targets; the requirement is an adequate triage.
1. Scoping (first 2 hours after the KEV addition)
   - Confirm the CVE is on in-scope assets and that the finding lands in the 3-day forensic triage tier.
   - Stand up the triage team and pull in whoever else is needed.
   - Bound the affected systems, services and network segments.
   - Open an out-of-band channel for the response that does not ride on infrastructure that may be compromised.
2. Preserve and collect evidence (2 to 24 hours)
   - Capture volatile state first: memory, caches, registry, live connections.
   - Where you can, do not change or patch a system until its evidence is collected.
   - Then collect less volatile and on-disk data from the affected systems.
   - Stay inside the alert scope; the guidance says “do not collect data beyond the incident/alert scope”.
   - Keep an evidence log: item, source system, date and time, collector.
3. Critical patching and stabilization (2 to 24 hours)
   - Once evidence is in hand, apply the available critical patches; patching can destroy artifacts.
   - Work with system owners to stabilize business services the patch disturbs.
4. Contain and control (6 to 24 hours)
   - Start containment after the first evidence pass, coordinated with collection and patching (“Premature containment can destroy vital evidence.”).
   - Contain without tipping off the intruder, who may otherwise dig in or cover tracks.
   - Isolate affected and suspected systems and infrastructure, and write down what was isolated.
5. Triage analysis (24 to 48 hours)
   - Look for, and record evidence of: unauthorized access to systems, accounts or data; attacker presence; lateral movement; persistence; data staging or exfiltration.
   - Verify each indicator of compromise and check whether it appears elsewhere in the environment.
   - Document every analysis step.
6. Escalation decision (48 to 72 hours)
   - Write a forensic triage report: incident timeline, actions taken, technical findings as who/what/where/when, containment and mitigation so far, recommended next steps.
   - No evidence of compromise: raise monitoring and finish remediation.
   - Compromise suspected: keep working the indicators and decide the escalation path to incident response.
   - Compromise confirmed: move to full incident response under your own incident and notification procedures. (The guidance sends federal agencies to CISA's Incident Reporting System.)
```
