# CS 6727 Progress Log — 5 September 2026, Addendum 2 (6–8 Sept: Progress Report 1 submitted; AI-policy disclosure; design notes; open-item delta)

Continues `CS6727_Progress_Log_2026-09-05_Addendum.md` (same chat, Sun 6 – Tue 8 Sept). Most of this chat's later content was explanatory (detector signals, table definitions, held-out design, Ghidra first pass vs. signal pass) and is already carried by the planning documents; only closures, new items, and design notes are recorded here. Prepared with Claude (Anthropic), claude.ai chat interface.

**To resume in a new chat (step 4B remainder):** upload this addendum, the 5 Sept addendum, `CS6727_Step4B_Prep.md`, the **repo copy** of `CS6727_QuantumReadiness_Empty_Results_Tables.md`, and `CS6727_Timetable.md`, then state "QED install, then Q4."

---

## 1. Progress Report 1 + revised proposal — submitted Sun 6 Sept

Submitted as one document (report body + Appendix carrying the instructor-comment responses and the revised proposal). Markdown copy `Tanquary_CS_6727_Progress_Report_1.md` retained — belongs in `docs/`. Verified from the markdown: [12], [13], [14] each appear twice (Motivation + References) — the [12] orphan is resolved; no † markers remain; [7]'s bracketed description removed; duplicated "(2026)" in [9]/[10] removed. **Still missing:** the colons after "QED-Lite" and "ML-QED-Lite" in the [9]/[10] titles — cosmetic; fix in the next report, no erratum.

**Closes:** the Window 1 submission criterion (added 5 Sept); items **12–14** by assertion (silence through Fri 26 Sept = acceptance, per the 5 Sept ruling); **34** (deadline); **35** ([12] marker). Log the Window 0 closure pattern: submitted, confirmation saved, recorded here.

## 2. AI-policy check (item 33) — closed

Course policy obtained (generative AI permitted under Responsibility / Transparency / Documentation; content used directly and process use both require acknowledgment; AI content cited like any source; prompts/outputs should be kept). Disclosure placed as a labeled section between "Report Outline" and "References" in the report body, naming the AI-drafted-then-revised sections and the process uses, with a verification statement; one-line pointer added to the Appendix title block; tool cited as reference **[17] Anthropic. (2026). *Claude* [Large language model]. https://claude.ai**. Disclosure to be updated each report.

## 3. Design notes recorded (not decisions; assign to the window named)

- **Window 3 — manifest schema:** carry `prog_opt` and `lib_opt` as separate fields. The 3.3.1 build is -O2 only, so held-out C1 rows are program -O0 / library -O2, unlike 3.5 C1 rows where both are -O0. State this once in the report's evaluation section.
- **Window 6 — harness rerun modes:** distinguish (a) *re-extract signals from cached Ghidra projects* (minutes over the development split; the normal development cycle) from (b) *rerun the Function ID analyzer over cached projects, then re-extract* (required only when the FIDB changes; longer, rare). Changing the FID confidence threshold or family mapping is mode (a).
- **Window 6 — reachability outcome is three-valued:** reachable / not reachable / blocked at an indirect call (provider dispatch). Record all three in `results.jsonl`; never collapse the third into either of the first two.
- **Constants scan runs over raw data-section bytes**, using Ghidra's defined-data layer as a bonus, not as the search space (tables reached via computed addresses may remain undefined bytes). Code→data cross-references attach a constant hit to a function, which is what hands it to the reachability walk.
- **Methodology stage order (as written for the report):** build + freeze libraries → build, verify, freeze corpus → develop detector on the 3.5 split, freeze → run QED over the frozen corpus (after detector freeze; failures recorded as outcomes) → held-out run once → tables by script from `manifest.jsonl` + `results.jsonl` (Table 6 excepted).

## 4. Open items (delta from the 5 Sept addendum)

- **Closed:** (12) (13) (14) (33) (34) (35) — per §§1–2.
- **New:** (40) **export chat transcripts** — Settings → Privacy → Export data, custom range from ~24 Aug 2026; store privately (never in the repo; item 19 makes it public); repeat at each progress-report deadline so the disclosure's "retained and available on request" stays true. (41) **table numbering discrepancy** — report body numbers Tables 1–9 (Primitive availability = 7, Held-out = 8); repo tables doc and proposal design use 1–8 with 3a/3b (Primitive availability = 6, Held-out = 7). Pick one scheme before the final report; **[rec]** keep the repo's.
- **Updated:** (28) reference completion — remaining: [4] Mosca edition check; [9]/[10] colons. (37) proposal nits — done except the colons (folded into 28). (39) Q4 disposition — still open; Window 1 has closed with Q4, QED install, snapshot 4, and the Kestrel read carried into Window 2.
- **Unchanged:** (7) 4B remainder · (9)–(11) · (15)–(24) · (19) November · (25) Kestrel read · (26) Quantum Insider (do-not-cite) · (27) related-work structure · (29) DecompInterface grep · (36) Kestrel complement-clause verification · (38) Windows-copy sync.

## 5. Artifacts produced 6–7 Sept

- `CS6727_Project_Task_Schedule.docx` — three-column week/task/status table, project tasks only (course artifact; not repo material).
- `Tanquary_CS_6727_Progress_Report_1.md` — submitted copy (repo, `docs/`).
- Drafts absorbed into the submitted report (not retained separately): Solution Statement, Methodology paragraph + QED stage insertion, completed/next-two-weeks task lists, AI Assistance Disclosure text.

## 6. Timetable status at hand-off (Tue 8 Sept)

Window 1 closed 6 Sept with four criteria carried into Window 2: **QED install** (do first — apt deps + last deliberate `apt` upgrade precede any frozen build, footnote 2), **Q4**, **snapshot 4**, **Kestrel read**. Window 2 (Mon 7 – Sun 13 Sept) is otherwise unstarted. The §2 timetable edits from the 5 Sept addendum (Window 1 / Window 4 / slack-note wording) should be applied when the timetable is next committed, marking the Window 1 submission criterion checked.

## 7. Commit list for this hand-off

`docs/CS6727_Progress_Log_2026-09-05_Addendum.md`, `docs/CS6727_Progress_Log_2026-09-05_Addendum2.md`, `docs/Tanquary_CS_6727_Progress_Report_1.md`, the edited `docs/CS6727_Timetable.md`; by name; `git status --short` before and after; push.
