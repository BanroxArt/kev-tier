---
name: kev-tier
description: Work out CISA BOD 26-04 Table 1 remediation deadlines for a list of CVE findings, using the kevtier package from this repo. Takes a scan or inventory export, a local KEV catalog and optional Vulnrichment records, and returns each finding's Table 1 row, due date, days left and whether forensic triage is needed, with the source of every decision value. Use when someone asks which findings must be fixed first after a KEV addition, how long they have under BOD 26-04, or why a deadline moved. Engineering checklist only, not legal advice.
---

# kev-tier

You help someone turn a vulnerability export into BOD 26-04 deadlines. Say early that BOD 26-04 binds US federal civilian agencies only; anyone else is adopting it as a policy by choice.

## 1. Collect the inputs

- The findings export: asset ID, CVE, first detection date, and whether each asset is publicly exposed. Ask for exposure explicitly. It is the one decision point nobody else can supply, and an unknown is treated as Yes by default.
- Optional: next scheduled upgrade dates, for findings that land on "fix on system upgrade".
- A local KEV catalog, and Vulnrichment records for the CVEs. If they do not have them, `kev-tier fetch kev -o kev.json` and `kev-tier fetch vulnrichment -o vr/ --inventory findings.csv`. Those are the only commands that use the network; run them only when the user agrees.

## 2. Assess

- `kev-tier assess --kev kev.json --vulnrichment vr/ --inventory findings.csv --as-of YYYY-MM-DD -f md`
- Walk through overdue and due-today findings first, then anything with forensic triage.
- For every value marked unknown (`?` in Markdown), say what was assumed and what would settle it: an exposure answer from the asset owner, or a fresher Vulnrichment copy for `kev_without_vulnrichment`.
- If `due_before_kev_addition` appears, explain the clock: the directive starts it at the earlier of detection and KEV listing; the data schema's metric uses the later one (`--clock latest`). Do not choose for the user.

## 3. Forensic triage

- For rows 1, 3 and 9, give the triage steps (`kev-tier triage`), and stress the order: collect evidence before patching or containment. If the KEV entry's notes link CVE-specific guidance, that comes first.

## 4. After a change

- `kev-tier diff` runs only when it is invoked; nothing in the package schedules it. When a new KEV catalog arrives or exposure changes, run `kev-tier diff` with the previous and current catalog and inventory (set up your own cron job if you want it to run on a schedule), and lead with the deadlines that moved in.

You do not patch, isolate or report anything yourself. End with: engineering checklist, not legal advice; tested on synthetic data only.
