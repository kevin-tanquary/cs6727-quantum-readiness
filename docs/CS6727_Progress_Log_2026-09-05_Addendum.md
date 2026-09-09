# CS 6727 Progress Log — 5 September 2026, Addendum (Status review; items 12–14 ruling; Q3 executed and committed; repo housekeeping)

Continues `CS6727_Progress_Log_2026-09-05.md` (revision finalization). This addendum covers a separate chat on Saturday 5 Sept, afternoon: status review against the timetable, the ruling that closes items 12–14, step 4B **Q3 executed and recorded as (T)**, and repo housekeeping. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. Recommendations by Claude that the student has not yet ruled on are marked **[rec]** and are not decisions.

**To resume in a new chat:** upload this addendum, the 5 Sept log, the 4 Sept log, the 1 Sept log + addendum, `CS6727_Step4B_Prep.md`, the **repo copy** of `CS6727_QuantumReadiness_Empty_Results_Tables.md` (Table 6 now filled), `CS6727_Timetable.md` (with the §2 edits applied), `CS6727_Reading_List.md`, and the proposal revision, then state the task.

---

## 1. Status at session start (Sat 5 Sept)

Window 0 closed. **Window 1 (closes Sun 6 Sept): 2 of 8 criteria checked** (Q1, Q2). Open: Q3, Q4, QED install, instructor email, snapshot 4, Kestrel read. Proposal revision: the uploaded `Tanquary_CS_6727_Project_Proposal_v2.md` is the near-final state (16 refs; [7]/[11] authors filled; **[12] marker present on the obligation sentence in this .md — confirm the .docx matches, then item 35 closes**). Submission status at session start: not yet submitted; **student states the revision is on target for submission Sun 6 Sept evening.** Item 34 (revision deadline) is thereby resolved.

**Concerns raised (Claude) and outcomes:**
- Window 1 cannot close as written — Q4 + QED install + Kestrel are three evenings against two days plus the submission. **[rec]** move Q4 formally into Window 2 (nothing in Windows 2–5 consumes its answer); do QED apt deps + install first because they gate Monday's frozen builds (footnote 2: no `apt` between frozen builds and freeze). Student has not yet ruled; Q4 disposition remains open.
- Reading load (Kestrel + QED full read + two skims) is concentrated in Windows 1–2; feasible only in build-wait time.
- Windows 3–4 carry no buffer; any Window 1 overhang not absorbed by Window 2 lands there.
- Minor: Q2 negative control still (T-sbx) only; item 29 grep still open.

**Proposal reference nits found in the uploaded .md (fix before submission, item 37):** [9] and [10] each print "(2026)" twice and titles lack the colon after "QED-Lite" / "ML-QED-Lite"; [7] carries a square-bracketed description after the title (fails the 5 Sept log §1 acceptance test: no bracketed text other than the [n] marker); [4] Mosca edition unchecked (item 28); Problem Statement mixes "[8][9][10]" with "[5], [6]." (the latter also placed after the period).

## 2. Ruling — items 12–14 closed by the revised proposal (student, 5 Sept)

The instructor's three comments are addressed **in the revised proposal**, not by a separate email; the standing "instructor email" item is **withdrawn as a task**. Items 12–14 (QED line qualifies as "better security guarantees"; single-library scope acceptable for 5 credits; held-out split / fallback framing / tool name deferred) are **asserted by the revision** — Deliverable 3, Deliverable 1 + Out of Scope 3, Deliverable 1 respectively. **The instructor's acceptance of the revision is the confirmation; silence through Fri 26 Sept counts as acceptance** and Window 5 proceeds on that basis. An objection before the 26th is handled under footnote 3 (unfreeze).

**Timetable edits implied (to apply to `CS6727_Timetable.md`):**
- Window 1: replace "Instructor email sent with items 12–14; send date in log" → *Revised proposal (instructor comments addressed) submitted by Sun 6 Sept evening; confirmation saved; recorded in log — closes items 12–14 by assertion and item 34.*
- Window 4: replace "Instructor answer to (13) received, or escalation noted" → *No scope objection from instructor on the revised proposal by Fri 26 Sept (silence = acceptance per 5 Sept ruling); if an objection arrives, disposition recorded before freeze.*
- Slack note: "Must not slip: (13)" → "Must not slip: the revised-proposal submission (vehicle for 12–14 and 34)."
- Residual risk noted, not scheduled: silence is only meaningful if the revision is read before the 26th; a one-line nudge around 19 Sept is cheap insurance and stays inside the ruling.

## 3. Q3 — Table 6 primitive availability: **(T), closed, two witnesses**

### 3.1 Fixture
`step4b/prov_test.c` extended (default-provider section only) with `probe_pkey(name, group)` — `EVP_PKEY_CTX_new_from_name` then, when `group` is given, `EVP_PKEY_keygen_init` + `EVP_PKEY_CTX_set_group_name` (proves the named group's parameters are compiled into this static libcrypto, not just the algorithm shell) — and `probe_md` via `EVP_MD_fetch`. Linked statically against B1 as before. Output width of the new rows (`%-12s`) differs from the old (`%-14s`); cosmetic, left as is.

### 3.2 Fetch matrix (`step4b/results/q3/q3_fetch_matrix.txt`)
Library banner `OpenSSL 3.5.8 25 Aug 2026`. Default provider only: AES-128-CBC, AES-256-GCM, DES-EDE3-CBC, DES-EDE-CBC FETCHED; DES-ECB, DES-CBC not available. **RSA FETCHED; EC FETCHED (P-256 group OK); DH FETCHED (ffdhe2048 group OK); SHA2-256, SHA2-512 FETCHED.** After `OSSL_PROVIDER_load(NULL,"legacy")`: load OK; DES-ECB, DES-CBC FETCHED. Q2 matrix reproduced unchanged around the new rows.

### 3.3 CLI cross-check (`step4b/results/q3/q3_cli_list.txt`)
`apps/openssl` built in B1 (`make apps/openssl`; `no-shared` ⇒ links the same `libcrypto.a`). `version -a`: 3.5.8, built Sun 30 Aug 07:26:28 UTC, compiler line `… -Wall -O3 -O2 …` — **prep §1.2 flag-ordering fact witnessed by the binary itself**; configure options are *not* shown by `version -a` (remain in `configdata.pm`). `list -providers`: `default` only. `list -key-managers`: RSA, DH, EC @ default (also DSA, X25519/448, Ed25519/448, SM2, ML-DSA-44/65/87, ML-KEM-512/768/1024, four X25519/P-256/P-384/X448 + ML-KEM hybrids, twelve SLH-DSA variants). `-signature-algorithms`: RSA-SHA2-*, ECDSA-SHA2-*; `-key-exchange-algorithms`: DH, ECDH. `-digest-algorithms` Provided: SHA2-256, SHA2-512 @ default. `-cipher-algorithms` Provided: AES-*, DES-EDE3-CBC, DES-EDE-CBC @ default; **no DES-ECB/DES-CBC**. With `-provider legacy -provider default`: 33 entries @ legacy incl. DES-ECB, DES-CBC; all `default` entries retained (fallback rule from Q2 §3.2 seen from the CLI).

**Reading note (record for November):** the `Legacy:` heading in `openssl list` digest/cipher output is the old compiled-in name/NID registry (`EVP_get_cipherbyname` era), **not the legacy provider** — DES-ECB, RC4, MD4 appear under it even with no legacy provider loaded. Only the `Provided:` section answers "can this be fetched."

### 3.4 Table 6, OpenSSL 3.5 column — filled in the tables doc
RSA ✓ · ECDSA/ECDH (P-256) ✓ · DH (ffdhe2048) ✓ · AES ✓ · SHA-2 ✓ · **DES ⚠** (`no-module enable-legacy` at configure; program loads **both** `default` and `legacy`) · TDEA ✓ (default provider). Evidence line added under the legend. **3.3.1 column deferred to the Window 2 held-out build night** (already a Window 2 exit criterion; no timetable edit needed).

### 3.5 Recorded
`version -a` block appended to `step4b/step4b-provenance.txt` under B1 (rule restated: `versions.txt` = persistent environment — gcc/binutils/glibc/Ghidra/PyGhidra/Python/QED commit + venv; `step4b-provenance.txt` = per-probe-build blocks; B1 is a throwaway build so its `version -a` is provenance, not environment). `ldd prov_b1 | grep -c libcrypto` = 0 to be confirmed in the log line if not already captured.

### 3.6 Commits (both pushed)
- `e0c9a52` — Q3: `prov_test.c`, `results/q3/` (two files), provenance block, tables doc (Table 6 filled).
- `5945859` — housekeeping (§5).

## 4. Detector-phase observations parked under item 23 (not tasks)

- **PQC constants incidental in every static default-provider image.** ML-KEM / ML-DSA / SLH-DSA / hybrids are compiled into `default`; static binaries pulling the default provider likely carry NTT tables and the q=3329 / q=8380417 constants whether or not used — relevant to Table 3b incidental counts and to Kestrel's detection surface (its complement claim survives; its constants will be *present* in QV-only binaries).
- **Algorithm-name strings are not evidence.** The `Legacy:` registry means every name ("DES-ECB", "AES-128-CBC", …) exists as data in every static libcrypto image. A string hit alone says nothing; only a *reference from reachable code* to the fetch-name string would — the constraint on the "fetch-name as fifth channel" idea (out of scope; design-chapter note).
- **Named DH groups have fixed primes.** OpenSSL ships ffdhe/MODP primes as static data (`crypto/bn/bn_dh.c`). The working line "RSA and DH have no fixed constants" is true of the algorithms but may be false of a binary linking a named-group table — and, per Q1's incidental-linkage pattern, the prime may land in binaries that never use DH. One `strings`/hex check on the DH probe binary once the DH program exists; either adds a signature-file entry or confirms the assumption.

## 5. Repo housekeeping (T)

- **Tables doc brought under version control** at `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md`, copied from the Windows host (`/mnt/c/Users/kevin/OneDrive/Documents/Desktop/GA Tech/CS 6727/Claude Markdowns/`). CRLF check clean (UTF-8, LF). File mode fixed 100755 → 100644 (DrvFs copies arrive executable). **Rule adopted: the repo copy is the master; Windows copies are exports** (reachable at `\\wsl$\kali-linux\home\kevin\cs6727\docs\`). Same treatment owed to any other planning doc still Windows-only (item 38).
- **`.gitignore` corrected.** The 1 Sept log §6 claim that `prov_b1`, `aes_b*`, and `scratch_*` had been added as ignore entries was **inaccurate** — `git status` showed all of them untracked; the file contained only the tarball, source dir, and three build-tree entries. Six entries added 5 Sept (`step4b/prov_b1`, four `aes_b*` binaries, `step4b/scratch_*/`); verified with `git check-ignore -v`.
- `scratch_b1/`, `scratch_b2/` — the 1 Sept addendum §2 recorded them deleted; they still existed. **Deleted 5 Sept.** (Q4 re-extracts B1 under `fid-objs/openssl/3.5.8/O2asm/`.)
- `step4b/openssl-3.5.8.sha256` committed (tarball hash provenance).
- Working tree clean after `5945859`.

## 6. Conceptual explanations given this session (for the record; no new decisions)

Four detector channels (constants, FID, banners, reachability; all at disassembly level — basis of the "disassemble" ruling). OpenSSL 3.x provider dispatch: `OSSL_DISPATCH` function-pointer tables selected by string lookup at fetch time; no static call edge from EVP to the implementation — the reachability gap; linker pulls every registered algorithm regardless of use — the incidental-noise source. Why P-256 (deployment prevalence; order fragment already in the signature file; `ecp_nistz256` asm objects make it an asm-axis probe for FID/banners) and ffdhe (standardized RFC 7919 groups; runtime param generation too slow for the functional-check sweep). The gap claim: Problem Statement ¶2 sentence tightened to "quantum vulnerability" and grounded in QED §VIII + the QED-Lite/ML-QED-Lite trajectory; Kestrel [11] cited pre-emptively as the complement.

## 7. Corrections and supersessions

- 1 Sept log §6 ("added as explicit `.gitignore` path entries") → **superseded**: entries did not exist; added 5 Sept in `5945859`.
- 1 Sept addendum §2 ("`scratch_b1/`, `scratch_b2/` deleted") → **superseded**: deleted 5 Sept.
- 5 Sept log §1 ⚠ ([12] marker) → **present in the uploaded .md**; .docx confirmation still owed (item 35).
- 4 Sept / 5 Sept logs' "instructor email (items 12–14 + feedback ack + deadline question)" → **withdrawn as a task** per §2 ruling; items 12–14 close by assertion; item 34 closed (deadline = Sun 6 Sept evening, student's target).
- Timetable Window 1 / Window 4 / slack-note wording → **to be edited** per §2 (not yet applied at log time).
- Table 6 (tables doc §4.2) → 3.5 column **filled (T)**; 3.3.1 column pending Window 2.

## 8. Next steps (order proposed; QED first because it gates Monday)

1. **QED install:** apt deps (`python3-dev build-essential cmake autoconf libtool libssl-dev graphviz graphviz-dev`) + last deliberate `apt` upgrade, both dated in log; Python 3.10 venv (`uv venv --python 3.10` or pyenv); `angr==9.2.20` pin attempt, fallback newest angr with deviation recorded; one end-to-end run under `ulimit -v` + `timeout`; repo commit hash + venv Python/angr → `versions.txt`. Reminder: QED's own `openssl-install.sh` pins 3.3.1 (V, prep §6).
2. **Kestrel read** tonight if energy permits (before submission is the ideal ordering; erratum path if not).
3. **Proposal:** fix the four §1 nits; confirm [12] in the .docx; run the 5 Sept log §1 acceptance test; **submit Sun 6 Sept evening; save confirmation; record.**
4. **Q4** — either Sun 6 Sept if time, or formally moved to Window 2 with a one-line log note **[rec]**.
5. **Snapshot 4** after the apt work and before any frozen build, whatever else has closed.
6. Item 29 grep (`grep -rn "DecompInterface\|decompile"` from repo root); one line either way.
7. Apply §2 timetable edits; commit this addendum + timetable; push. Sync Windows copies from the repo (item 38).

## 9. Open items (delta from the 5 Sept log)

- **Closed:** (12) (13) (14) — by assertion in the revised proposal; silence through 26 Sept = acceptance (§2). (34) revision deadline — Sun 6 Sept evening. **Q3** (part of item 7).
- **Updated:** (7) 4B remainder — Q3 done; Q4, QED install, snapshot 4 pending. (23) detector-phase notes — three additions per §4. (28) reference completion — remaining: [4] edition check + the §1 nits. (35) [12] marker — present in .md; confirm .docx.
- **New:** (37) four proposal reference nits (§1) before submission. (38) bring any remaining Windows-only planning docs into the repo; repo copy is master; sync Windows exports from `\\wsl$`. (39) Q4 disposition — Sun 6 Sept or Window 2 **[rec]**; student to rule.
- **Unchanged:** (9)–(11) · (15)–(22), (24) · (19) November · (25) Kestrel read · (26) Quantum Insider (do-not-cite) · (27) related-work structure · (29) DecompInterface grep · (33) AI-policy check · (36) Kestrel complement-clause verification.
