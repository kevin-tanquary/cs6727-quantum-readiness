# CS 6727 Progress Log — 18 September 2026 (static-PIE decision; `config` label; tables doc v7; second edit: `no-asm` probe subset, tables doc v8)

Continues `CS6727_Progress_Log_2026-09-17.md`. Covers two chats on Fri 18 Sept. **First edit (§§1–9, Thu 17 – Fri 18 Sept):** Window 3's first two design boxes — the static-PIE decision (closed) and `prog_opt`/`lib_opt` (contract sharpened; box still closes on the first manifest row). One measurement on an existing throwaway probe. **Second edit (§10, Fri 18 Sept afternoon–evening):** the `no-asm` probe subset box — program set, symbol state, and manifest location all decided; tables doc v8 and the timetable committed. Design decisions only — no measurements, no builds, no compiles, no apt activity in either chat. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **(R)** = extracted from the cited paper's text. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat; a design decision, not a measurement.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (18 Sept, second edit) and `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v8), then state **"Start Window 3: generator config table"** (§10.7 item 1). The 17 Sept log is needed only for the read extractions; the 14 Sept log only for the build details. Repo state at hand-off: **`<G>`** on `origin/master` (this log, second edit), on top of `9dfd86c` (timetable, 18 Sept second edit), `3718b24` (tables doc v8), `4a89dec` (this log, first edit), `86fdc53` (timetable, 18 Sept first edit) and `7945efd` (tables doc v7).

*Superseded resume line from the first edit, kept for the record:* "Start Window 3: `no-asm` probe subset config" — done, §10.

---

## 1. Static-PIE decision (T) — Window 3 box closed

**Decision:** keep PIE; the manifest carries an `image_base` field on every row. The generator does not pass `-no-pie`. The rebase is applied wherever a linker-map or `nm` address meets a Ghidra address, by the rule `shift = ghidra_image_base − elf_linked_base`; a non-PIE binary is the shift-0 special case, so one code path handles both ELF types.

**Evidence (T)** — `$HOME/cs6727-scratch/t6-331/aes_331` (static, -O2 program against the frozen `3.3.1-O2` archive; throwaway probe, footnote 1):

```
readelf -h aes_331 | grep -E 'Type|Entry'
  Type:                              DYN (Position-Independent Executable file)
  Entry point address:               0x6e0f0
readelf -lW aes_331 | grep LOAD | head -1
  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x06c598 0x06c598 R   0x1000
nm aes_331 | grep ' T main$'
  000000000006e020 T main
```

PyGhidra on the same file (`$HOME/cs6727/.venv`, PyGhidra bundled with Ghidra 12.1; `open_program()`):

```
image base: 00100000
main: 0016e020
```

Shift = `0x100000 − 0x0` = `0x100000`; `0x6e020 + 0x100000 = 0x16e020` ✓. Confirms the Q1 `DYN` result (11 Sept log §1.2). Because `aes_331` is a static link, it also shows that on this toolchain `gcc -static` yields a PIE image, so static and dynamic rows share the same base. A dynamic-binary measurement was not run this session; the Window 6 rebase box makes the harness assert the computed base against the manifest on every row, which covers it.

**Why `image_base` over `-no-pie`:** equal implementation cost; matches how the target population's binaries are built (distro defaults are PIE); the detector must derive the shift from the ELF header and Ghidra's actual base for unknown inputs anyway, so the corpus field is a per-row cross-check rather than a special case.

**API note:** PyGhidra 3 (Ghidra 12.1) reports `open_program()` as deprecated — "use `open_project()` and `program_context()` or `program_loader()` instead". The 27 Aug smoke test used the old call; the Window 6 harness is written against the new one (project under `$HOME/cs6727-scratch/ghidra/`, footnote 6(b); import once, reopen by project path — the §5.1 "analyze once, cache the project" rule).

**Environments, for the record.** Two venvs exist: `$HOME/cs6727/.venv` (Kali system Python 3; `pyghidra` from the Ghidra 12.1 bundle, `pyelftools`, `pandas`, `jsonschema`; used for the smoke test, Q4 and this measurement) and the QED venv (`uv`, Python 3.10.21, `angr==9.2.20`; no PyGhidra). If `versions.txt` does not yet list both with their Python versions, add them with the QED description-JSON entry (Window 2 carried box). [rec]

## 2. `prog_opt` / `lib_opt` — contract sharpened, box open

No decision was pending on the split itself (v5, 15 Sept). Working through the writer's rules exposed one gap: the v5 §9 sentence defined the configuration label as "`lib_opt`, `linkage` and `stripped`", but Table 7 lists held-out C1 and C5 as separate rows and there is only one 3.3.1 build (`3.3.1-O2`). Those two rows share all three fields and differ only in `prog_opt` (`O0` vs `O2`), so a script implementing the sentence literally would merge held-out C1 into C5.

**Resolution (v7 §9):** the label is an explicit manifest field, `config`, written by the generator from the config file and never derived. On dev and probe rows it coincides with `lib_opt` + `linkage` + `stripped`; on held-out C1 it does not, and the bullet says why. The writer asserts `prog_opt == lib_opt` on every row except held-out C1 and fails the run on any other divergence. `lib_opt` comes from a lookup keyed on `library_build_id` (`3.5.8-O0-noasm` → `O0`, `3.5.8-LTO` → `LTO`), not from parsing the id string. The alternative — defining the label by `prog_opt` — works mechanically but makes a label reading `-O0` describe `-O2` crypto code; rejected.

**Box state:** closes on the generator's first manifest row, pasted here; the first held-out C1 row is pasted when built (Window 5) to confirm the divergence. `binary_id` convention untouched; the example id's `O2` is ambiguous on a held-out C1 row — decide when the writer is written (using the `config` label in the id would remove the question). [rec]

**Build detail to pin at config time, not this box:** static LTO rows (C11/C12) need the program compiled and linked with `-flto` as well, or the linker meets the archive's GIMPLE objects without the plugin. Check the `3.5.8-LTO` provenance block for fat objects before writing the config.

## 3. Findings

- **Static links are PIE on this toolchain.** Not the Debian-family default expectation (`gcc -static` → `EXEC`); measured, not assumed. The generator's two link shapes therefore produce the same ELF type and the same Ghidra base.
- **Ghidra's default base for a `DYN` image is `0x100000`** on Ghidra 12.1, matching the value the timetable box carried since 11 Sept.
- **Held-out C1 is a labelled exception, not a derivable configuration.** It exists for QED comparability; the manifest now says so in its own fields.
- **The step-1 worry was real but resolved by the measurement:** Q1's `DYN` result came from a static link, and `aes_331` is also static, so the finding transfers to the generator's static rows directly; dynamic rows are the default-PIE case.

## 4. Tables doc v7 (commit `7945efd`)

No table or corpus change:
- **Header:** v7 line above v6.
- **§9 example:** `"image_base": "0x100000"` after `library_build_id`; `"config": "C8"` after `program`.
- **§9 bullets:** `prog_opt`/`lib_opt` bullet rewritten (value sources; `prog_opt` recorded, not scored); new `config` bullet with the rule and the writer assertion; `image_base` bullet replaced by the decision with the measured numbers and the detector/harness split.
- **§10:** new subsection "18 September - v7", two rows.

## 5. Corrections (this log)

- Tables doc v5 §9, label rule ("defined by `lib_opt`, `linkage` and `stripped`") — could not distinguish held-out C1 from C5. Superseded by the v7 `config` bullet (§2).
- 17 Sept chat / this chat: "held-out C1 derives as C5" was said loosely; precise statement is that the v5 rule excludes `prog_opt`, the only field on which the two rows differ.
- Timetable, Window 5 schema box: "`image_base` if chosen in Window 3" — now unconditional; `config` added.

*Second edit (§10):*
- Timetable, Window 5, "`manifest.jsonl` has 240 rows" and "sha256 manifest of all 240 binaries" — with the probe rows in the same file (§10.3) the file has 245 lines. Reworded 18 Sept second edit (`9dfd86c`): 240 rows with `probe: false` plus 5 with `probe: true`; sha256 manifest covers 240 + 5. The 240 count itself is unchanged; only the `wc -l` expectation was wrong.
- Tables doc v7 §9, `probe` bullet, "If Window 3 chooses a separate probe manifest instead, `probe` is dropped from this schema" — moot after §10.3; sentence removed in v8 (`3718b24`).
- Tables doc v5–v7 §3.3 and Table 4 note, expected probe result "constant rules unchanged" — true but under-specified: it did not say that the RSA constant cell is empty on every build, so the RSA row of the probe could later have been read as a probe-specific failure. Restated per family in v8 §3.3 and Table 4 note (§10.4).
- This log, first edit, §9 Next item 1 ("carried under the `probe` flag or a separate manifest — decide which") — decided, §10.3; item superseded by §10.7.

## 6. Timetable (commit `86fdc53`)

- Header: "**updated Friday 18 September 2026** (static-PIE box closed — keep PIE, `image_base`; `config` label made an explicit manifest field; tables doc v7 box added and ticked; Window 6 rebase box added — see the 18 Sept progress log §1)".
- Window 3: static-PIE box ticked citing §1; new ticked box for tables doc v7, `7945efd`; `prog_opt`/`lib_opt` box text now names `config` and the Window 5 held-out C1 paste.
- Window 5: schema box lists `config` and `image_base` unconditionally; asks for one held-out C1 row in the log.
- Window 6: new box — detector computes `shift = program.getImageBase() − elf_linked_base`; harness asserts it equals the manifest's `image_base` per row; both exercised once and logged. This is where the static-PIE box's "documented wherever `nm` addresses meet Ghidra addresses" clause now lives.

## 7. Files on disk at hand-off

| Path | State |
|---|---|
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v8, committed `3718b24` (v7 was `7945efd`) |
| `docs/CS6727_Timetable.md` | 18 Sept second edit, committed `9dfd86c` (first edit `86fdc53`) |
| `docs/CS6727_Progress_Log_2026-09-18.md` | this file; first edit committed `4a89dec`, second edit `<G>` |
| `$HOME/cs6727-scratch/t6-331/{prov_331,aes_331}` | throwaway probes (footnote 1); read only this session; untouched |
| `corpus/lib/openssl-*/` | five frozen trees; untouched |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC; no apt activity this session |

## 8. Commit list for this hand-off

- `7945efd` — `docs: tables doc v7 — static-PIE decision (keep PIE, image_base); config label made an explicit §9 field; prog_opt/lib_opt and label bullets rewritten; §10 v7 rows`.
- `86fdc53` — `docs: timetable — static-PIE box closed 18 Sept (image_base, 7945efd); prog_opt/lib_opt box names config; Window 5 schema box unconditional; Window 6 address-rebase box added`.
- `4a89dec` — `docs: 18 Sept log — static-PIE decision (T), config label, tables doc v7 and timetable recorded` (this file, first edit).

*Second edit:*
- `3718b24` — `docs: tables doc v8 — no-asm probe subset named (aes128_cbc, aes256_gcm, rsa_keygen, rsa_sign_pss, tdes_cbc), unstripped C3, rows in manifest.jsonl under probe flag; per-family pre-registered result; §9 probe bullet rewritten, binary_id uniqueness constraint; §10 v8 rows`.
- `9dfd86c` — `docs: timetable — no-asm probe box names five programs, unstripped, probe flag (tables doc v8, 3718b24); tables doc v8 box ticked; Window 5 count wording 240 + 5; Window 6 per-family probe expectation; Window 7 count assertion`.
- `<G>` — `docs: 18 Sept log, second edit — no-asm probe subset decided (programs, unstripped, probe flag), tables doc v8 and timetable recorded` (this file).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only. Push; then footnote 6(a) sync of this log, the timetable and the tables doc to the Windows side — first edit *done <time> local* / *pending*; second edit *done <time> local* / *pending*.

## 9. Next (first edit — superseded by §10.7)

1. ~~**`no-asm` probe subset in the generator config** (Window 3 box): which programs (≤5, AES and RSA fixtures first), static only, `lib_opt` `O0` against `3.5.8-O0-noasm`, `asm=false`, `probe: true`; carried under the `probe` flag or a separate manifest — decide which. Last design box before the generator itself.~~ *Decided, §10.*
2. **Generator config table** (§2 above): dev 12 rows, held-out 4 rows, probe rows; `config`, `library_build_id`, `prog_opt`, `linkage`, `stripped`; `-flto` handling for C11/C12 per the LTO provenance block.
3. **Carried from Window 2:** QED description JSON into `versions.txt` (one command; add the two venvs at the same time, §1 [rec]); ML-QED-Lite (ePrint 2026/1419) abstract/intro/conclusion skim under (R).
4. `des_ecb` verification against the frozen `3.5.8-O2` tree once the program exists.
5. Footnote 6(a) sync after `4a89dec` is pushed, if not already struck in §8.

---

## 10. Second edit — `no-asm` probe subset config (Window 3 box; tables doc v8)

Second chat of the day, Fri 18 Sept ~15:15–19:20 local. Every item below is a design decision taken on evidence already in the logs (Q1 1 Sept, Q4 11 Sept, decision 9 14 Sept); nothing was run. The box itself stays **open** — by the standing rule it closes on the artifact, which is the five probe rows in the committed generator config (§10.7 item 1), not on the decisions here.

### 10.1 What decision 9 had left open

Decision 9 (14 Sept log §4) fixed: one build (`3.5.8-O0-noasm`), ≤5 programs "AES and RSA fixtures first", static only, program and library at -O0, `asm=false`, rows outside the 240 and outside the held-out split, one Table 4 row. It left three things to this box: *which* programs; the symbol state (static and -O0 were fixed, stripped/unstripped was not, and the ≤5 cap implies one state, not both); and whether the rows live in `manifest.jsonl` under `probe` or in a separate probe manifest. The field values themselves (`asm`, `probe`, `lib_opt`, `linkage`, `library_build_id`) were never open — they follow from decision 9 and were already in the v5–v7 §9 schema; the first-edit §9 wording "pin the field values" meant only that the config table is where they get committed to a file.

### 10.2 Program set — five, all slots used [rec → accepted]

`aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc`. Cost is five static binaries at ~5 min Ghidra each (~25 min), so there was no reason to go under the cap.

| Program | Why in |
|---|---|
| `aes128_cbc` | Tests the §3.3 byte-order finding end-to-end on a corpus binary: the `no-asm` build has Te/Td in C byte order, and the signature file carries both orders. If the constant channel fires here, the fix is verified on corpus data rather than on the throwaway Q1 probes. |
| `aes256_gcm` | AES d=2, so one miss does not read as "constant rules broke"; GCM pulls a different asm object (`ghash-x86_64`) on the stock build, so it is a second, different FID-no-match case in the same family. |
| `rsa_keygen` | The clean FID row: truth is RSA alone, no hash contamination, so the cell is not muddied by SHA-2 being caught by constants. |
| `rsa_sign_pss` | One image with a FID-dependent family (RSA) and a constant-caught family (SHA-2, `role: internal`); the most persuasive single binary for the report, and it puts SHA-2 in the probe without spending a slot on `sha256_digest`. |
| `tdes_cbc` | Third table-based family (DES S-boxes), and it runs in the default provider (Table 6), so the probe does not inherit `des_ecb`'s legacy-provider dependency, which is still unverified (§10.7 item 4). |

Per-family probe denominators: AES 2, RSA 2, SHA-2 1 (internal), TDEA 1 — thin, but the row is a paired contrast, not a headline number.

**Deliberately out.** `composite_tls`: three families in one binary make per-signal attribution murky in exactly the table where attribution is the point. `negative_nocrypto`: the probe is about signal survival; the false-positive question lives in Table 3a, which excludes probe rows. **The one coin-flip slot** was `tdes_cbc` vs `sha256_digest` (SHA-2 as a direct call rather than `role: internal`); `tdes_cbc` taken for the legacy-provider reason above. Recorded so the swap is a known alternative, not a reopening.

### 10.3 Manifest location — `manifest.jsonl` under `probe: true` [rec → accepted]

No separate probe manifest. Reasons, in order of weight:

1. The two-file architecture says every table is a groupby over `manifest.jsonl` + `results.jsonl`, and the Window 6 probe box already says "same harness, no special path". A second manifest gives the harness two inputs, and then either `results.jsonl` mixes rows from two manifests (so a flag is needed anyway) or results split too and there are four files. The separate-file route does not remove the flag; it moves it into a filename.
2. Held-out rows are not in a separate file either; they are excluded by `split: heldout`. Probe rows are excluded by `probe: true` — one mechanism, a field filter, for both exclusions. Two mechanisms (a field for one, a file for the other) is how an off-by-five gets into a table.
3. The field was already in the schema and already documented as the analysis script's exclusion key; choosing the flag meant deleting one sentence from §9 rather than rewriting the bullet.

**Guard against the one real risk** (a probe row counted in the 240): the generator asserts `count(probe == false) == 240` and `count(probe == true) <= 5` at the end of a full run; the analysis script asserts the same before generating Table 1. Both are now in the tables doc (§5, §9) and the timetable (Window 5 manifest box, Window 7 tables box).

**Consequence: `manifest.jsonl` has 245 lines**, not 240. Timetable Window 5 wording corrected (§5 above); the sha256 freeze manifest covers all 245, stated as 240 + 5.

### 10.4 Symbol state — unstripped, `config: C3` [rec → accepted]

Neither channel under test reads symbols (FID hashes function bodies; constant rules scan bytes), so stripping adds nothing to the contrast. Keeping symbols means that when FID misses, the miss can be named function by function. `config: C3` is the ordinary label for -O0 / static / unstripped, so probe rows coincide with the label rule like every other dev row (v7 §9).

**Comparison row.** Once probe rows carry `config: C3`, the natural contrast is the dev-split C3 cells for the same five programs — same programs, same opt, same linkage, same symbols; only `asm` differs. Written into v8 §3.3 and the Table 4 note so the probe row is read as a paired contrast, not a standalone number.

**Pre-registered result, per family** (replaces the v5–v7 "FID no cross-opt matches; constant rules unchanged"): FID no cross-opt matches on RSA, AES, SHA-2 or TDEA; constant rules fire on AES, SHA-2 and TDEA; constant rules **silent on RSA, as on every build** — RSA has no tables, so that cell is not a probe effect and must not be read as one. Timetable Window 6 probe box now carries the same wording.

Full row contract for the five: `library_build_id: 3.5.8-O0-noasm`, `lib_opt: O0` (lookup), `prog_opt: O0`, `linkage: static`, `stripped: false`, `config: C3`, `lto: false`, `asm: false`, `probe: true`, `split: dev`.

### 10.5 `binary_id` — a second uniqueness constraint, format still open

`binary_id` is the primary key of `results.jsonl` and of the resumable harness (§5.1 rule 4). The first edit (§2) already noted the example id's `O2` is ambiguous on held-out C1 vs C5 and deferred the convention to the writer. The flag route (§10.3) adds a second pair the example format does not separate: a probe binary and its dev-split C3 twin share `program`, `config`, `prog_opt`, `linkage` and `stripped`, and differ only in `library_build_id` / `asm` / `probe`. `config` in the id resolves the held-out pair; it cannot resolve the probe pair, because a probe row *is* legitimately C3. The id therefore needs `library_build_id` (or a `noasm` token) as well.

A collision is silent — the harness either overwrites a result or, on resume, sees the key already filed and skips the second binary — so the writer asserts every `binary_id` unique before the first row is written (timetable Window 5 manifest box).

**Format not decided.** The constraint is recorded in v8 §9 (new `binary_id` bullet); the example ids stay illustrative. One candidate satisfies both constraints and reads cleanly in `results.jsonl`: `<library_build_id>_<program>_<config>` (e.g. `3.5.8-O0-noasm_aes128_cbc_C3` vs `3.5.8-O0_aes128_cbc_C3`; `3.3.1-O2_rsa_sign_pss_C1` vs `…_C5`). [rec] — decide when the manifest writer is written (§10.7 item 2), as §2 already says.

### 10.6 Schema redundancy raised and resolved — all four fields kept

Two observations in the chat, both correct as statements of fact about this corpus:

- `library_version` is a function of `library_build_id` — as are `lib_opt`, `lto` and `asm`; all four are lookups on the build id.
- `probe` is a function of `asm` (`probe == (asm == false)`) — but only because decision 9 made the one non-asm build a probe rather than an axis. A second probe of a different kind (the Window 4 `-DOPENSSL_AES_CONST_TIME` build, a LibreSSL slice) would be `probe: true` with `asm: true`; reopening the `no-asm` axis would make `asm: false` rows full members of the 240. `probe` records a design decision; `asm` records a build property. The exclusion key stays `probe`.

**Ruling:** keep all four. The schema is written to be readable by a third party with `jq` and no lookup table, and a groupby over `library_version` or `lib_opt` is simpler with the field present. Cost is the usual one — values that can disagree — so the writer asserts each derived field against the `library_build_id` lookup on every row, the same way it already asserts `prog_opt == lib_opt`, and asserts `probe == (asm == false)` so the coincidence is checked rather than assumed and fails loudly the day it stops holding. Writer rules, not schema changes; they go into v8 §9 the next time the file is touched, and into the config-table work (§10.7 item 1). No document changed for this item.

### 10.7 Next

1. **Generator config table** (first-edit §2; last step before the generator itself): dev 12 rows, held-out 4 rows, the five probe rows of §10.2/§10.4 with the field values in §10.4; `-flto` handling for C11/C12 per the `3.5.8-LTO` provenance block; writer assertions — `prog_opt == lib_opt` except held-out C1, derived fields vs the `library_build_id` lookup, `probe == (asm == false)`, `binary_id` unique, end-of-run counts 240 / ≤5. The Window 3 probe box closes when the five rows are in the committed file.
2. **`binary_id` convention** (§10.5) — decide with the manifest writer; candidate `<library_build_id>_<program>_<config>` [rec].
3. **Carried from Window 2:** QED description JSON into `versions.txt` (one command; add the two venvs at the same time, §1 [rec]); ML-QED-Lite (ePrint 2026/1419) abstract/intro/conclusion skim under (R).
4. `des_ecb` verification against the frozen `3.5.8-O2` tree once the program exists.
5. Footnote 6(a) sync after `<G>` is pushed, if not already struck in §8.
