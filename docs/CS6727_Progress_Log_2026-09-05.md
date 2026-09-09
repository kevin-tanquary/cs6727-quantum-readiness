# CS 6727 Progress Log — 5 September 2026 (Revision finalization; reference completion; reading list; timetable update)

Continues `CS6727_Progress_Log_2026-09-04.md` (the 4 Sept session backup). This log covers the same chat's continuation on 5 Sept: reviewer pass on the near-final revision, reference completion, the reading list, and the timetable update. Prepared with Claude (Anthropic), claude.ai chat interface.

**To resume in a new chat:** upload this log, the 4 Sept log, the 1 Sept log + addendum, `CS6727_Step4B_Prep.md`, `CS6727_QuantumReadiness_Empty_Results_Tables.md`, the **updated** `CS6727_Timetable.md` (4–5 Sept version with reading criteria), `CS6727_Reading_List.md`, and the final submitted proposal, then state the task.

---

## 1. Reviewer pass on the near-final revision (student's Word edits)

Student's edited revision analyzed (uploaded twice; second upload near-final). Verified clean: truncated fragment removed (blocking fix 1); CBOM defined by restoring v1's original first Motivation paragraph (blocking fix 3 — student's own text, no voice concern); markup apparatus fully gone (0 highlights/guillemets/flags); rendered list numbering correct; voice pass effective ("rather than" 7→0; performative-honesty phrases, epigram labels, duplicated parenthetical all gone); strikes applied consistently; [15]/[16] renumbering correct.

**⚠ TO CONFIRM BEFORE/AT SUBMISSION — [12] marker.** Blocking fix 2 was half-done at last verification: the obligation sentence is present in Motivation (resolves the dangling "this obligation"), but the **[12] marker was not on it**, leaving Ott & Peikert orphaned in the references. Fix: append [12] to the obligation sentence. Status at log time: unconfirmed — check before submission and amend this line when closed.

**Acceptance test for the reference sweep (blocking fix 4):** Ctrl+F "†" finds nothing; no entry contains square-bracketed text other than its [n] marker; the [4] italic working note deleted.

## 2. Reference completion — author blocks assembled from front pages (session evidence)

Formatted from student-supplied front-page author lists (ORCID ids, affiliation superscripts, IEEE membership tags stripped — never part of an APA entry):

- **[9] QED-Lite:** Kim, H.-G., Lee, S.-W., Bang, J.-W., Kim, U.-J., Kang, H.-J., Kim, M.-S., & Seo, H.-J. (2026). Cryptology ePrint Archive, Paper 2026/660. *(exact title from front page; add "(QED-Lite)" parenthetical after title if the name isn't in it, matching [8]'s "(QED)" pattern)*
- **[10] ML-QED-Lite:** Lee, S.-W., & Seo, H.-J. (2026). Cryptology ePrint Archive, Paper 2026/1419. *(same title rule)* — shared authors with [9] **confirm the single-lineage characterization** the problem statement's [9]–[10] citation leans on.
- **[13] Hasan et al.:** Hasan, K. F., Baee, M. A. R., Simpson, L., Islam, C., Rahman, Z., Armstrong, W., Gauravaram, P., & McKague, M. (2023). *IEEE Access, 11*, 23427–23450. *(title + DOI from page 1)*
- **[14] Näther SLR:** Näther, C., Herzinger, D., Gazdag, S.-L., Steghöfer, J.-P., Daum, S., & Loebenberger, D. (2024). *IEEE Access, 12*. https://doi.org/10.1109/ACCESS.2024.3450306 *(title + pages/article no. from page 1)* — first author confirms [7] Hidden Ciphers starts "Näther, C."
- **APA correction applied:** journal-article titles in plain text, journal + volume italicized ([8] is the correct template; earlier placeholder italics on titles were the report/book convention).
- **Still needed at log time:** [7] Hirsch's initial + exact title; [11] Kestrel author's full name + exact title; [13]/[14] exact titles; hyphenated given names keep hyphens in initials throughout.

## 3. Decisions recorded

- **Fairness properties cut — ruling (student):** pared to the single corpus-coverage property *to address the instructor's comments directly; for brevity and clarity of the proposal; no project change*. Full evaluation protocol stands in the recorded design (Table List honesty rules, timetable freeze/seal criteria). No banked-ammunition framing.
- **Drift audit (student question, answered):** **project scope unchanged** — corpus 240, 12 configs, four channels, QED sole baseline, windows/dates intact; two mid-session scope additions were both reversed under the promise-less rule (net zero). **Proposal scope narrowed** (intended direction). **Context refined, not drifted**, in three evidence-driven places: threat-model correction (vendors protect firmware via distribution encryption + tamper boundaries, not code obfuscation), motivation reframed entitlement→measured-gap, thesis tightened to "quantum vulnerability" with Kestrel as corroboration. **Real pressure is calendar, not scope:** revision work competed with Window 1's open criteria (Q3, Q4, QED install, instructor email, snapshot 4; window closes Sun 6 Sept).

## 4. New documents produced (both in repo pipeline)

- **`CS6727_Reading_List.md`** — 13 entries, 3 tiers, ranked by importance to this project (rule: papers the project makes claims about or builds against outrank papers it merely cites). Tier 1 homework: QED, Kestrel, Where's Crypto?, each with extraction goals including the two verification obligations the revision created (QED §IV–V P3 confirmation; Kestrel complement-claim confirmation). Tier 3 consult-as-needed by design.
- **`CS6727_Timetable.md` — updated (supersedes the 1 Sept version).** Nine reading criteria integrated as MOP exit criteria across Windows 1–6; header rule added (a read closes when its extraction is recorded, not when the PDF is opened); footnote 5 added (reading-order rationale; Tier 3 deliberately not criteria; Mosca [4] edition check assigned to item 28); slack note extended (skims never block a freeze; Window 5 carries no reading). Judgment calls recorded in footnote 5: Kestrel in Window 1 (ref [11] rides on the revision); QED full read in Window 2 (the Window 1 *install* needs dependencies, not the completed read); Windows 3–4 carry skims only (no buffer). kionactf README folded into the existing item-21 criterion (Window 4). Item 34 (revision exit criteria) still pending the deadline answer — deliberately not added.

## 5. Corrections and supersessions

- 1 Sept `CS6727_Timetable.md` → **superseded** by the 4–5 Sept version (reading criteria). The updated timetable's header cites the 4 Sept progress log; this addendum completes that evidence chain.
- 4 Sept log §8 next-steps 1–2 (voice pass → v4; † completion) → **in progress per §§1–2 above**; remaining: [7]/[11] details, exact titles for [9]/[10]/[13]/[14], the [12] marker, the † sweep.
- Reading-homework discussion (3-paper answer) → absorbed into `CS6727_Reading_List.md`; the list is authoritative.

## 6. Next steps

1. Finish references ([7], [11], titles, [12] marker); run the §1 acceptance test; **submit the revision; save confirmation; record "submitted" in a log line amending §1's ⚠ flag** (Window 0 closure pattern).
2. Then Window 1's open criteria before Sun 6 Sept: Q3, Q4, QED install evening, instructor email (items 12–14 + feedback acknowledgment + revision-deadline question), snapshot 4, Kestrel read (now a timetable criterion; note Kestrel-before-submission was the ideal ordering — if the revision ships first, the read still closes item 25 and any discrepancy found gets handled as an erratum to the instructor).
3. Commit: this log, the 4 Sept log, updated timetable, reading list; push.

## 7. Open items (delta from the 4 Sept log)

- **Updated:** (28) reference completion — partially done per §2; remaining: [7] Hirsch initial + title, [11] Kestrel author + title, [13]/[14] titles, [4] note deletion + edition check, † sweep. (30) voice pass — **done** per §1 verification (pending [12] confirmation). (31) split-terminology definition — **moot for the proposal** (fairness properties 3/6 cut removed the term); still applies to the report. (34) revision exit criteria — still pending deadline; timetable deliberately unmodified on this point.
- **New:** (35) confirm [12] marker appended before submission (§1 ⚠). (36) after the Kestrel read, verify the problem statement's complement clause against the full paper; erratum to instructor if wrong (extends item 25's extraction).
- **Unchanged:** (7) 4B remainder · (9)–(11) · (12)–(14) · (15)–(24) · (19) November · (25) Kestrel read (now Window 1 criterion) · (26) Quantum Insider (still do-not-cite) · (27) related-work structure · (29) DecompInterface grep · (32) marker sweep (subsumed into §1 acceptance test) · (33) AI-policy check.
