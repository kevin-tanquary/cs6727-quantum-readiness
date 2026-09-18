# CS 6727 Progress Log — 18 September 2026 (static-PIE decision; `config` label; tables doc v7)

Continues `CS6727_Progress_Log_2026-09-17.md`. Covers one chat, Thu 17 – Fri 18 Sept: Window 3's first two design boxes — the static-PIE decision (closed) and `prog_opt`/`lib_opt` (contract sharpened; box still closes on the first manifest row). One measurement on an existing throwaway probe; no builds, no compiles, no apt activity. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **(R)** = extracted from the cited paper's text. **[rec]** = Claude recommendation not yet ruled on.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (18 Sept version) and `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v7), then state **"Start Window 3: `no-asm` probe subset config."** The 17 Sept log is needed only for the read extractions; the 14 Sept log only for the build details. Repo state at hand-off: **`<F>`** on `origin/master` (this log), on top of `86fdc53` (timetable) and `7945efd` (tables doc v7).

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

## 6. Timetable (commit `86fdc53`)

- Header: "**updated Friday 18 September 2026** (static-PIE box closed — keep PIE, `image_base`; `config` label made an explicit manifest field; tables doc v7 box added and ticked; Window 6 rebase box added — see the 18 Sept progress log §1)".
- Window 3: static-PIE box ticked citing §1; new ticked box for tables doc v7, `7945efd`; `prog_opt`/`lib_opt` box text now names `config` and the Window 5 held-out C1 paste.
- Window 5: schema box lists `config` and `image_base` unconditionally; asks for one held-out C1 row in the log.
- Window 6: new box — detector computes `shift = program.getImageBase() − elf_linked_base`; harness asserts it equals the manifest's `image_base` per row; both exercised once and logged. This is where the static-PIE box's "documented wherever `nm` addresses meet Ghidra addresses" clause now lives.

## 7. Files on disk at hand-off

| Path | State |
|---|---|
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v7, committed `7945efd` |
| `docs/CS6727_Timetable.md` | 18 Sept edit, committed `86fdc53` |
| `docs/CS6727_Progress_Log_2026-09-18.md` | this file, committed `<F>` |
| `$HOME/cs6727-scratch/t6-331/{prov_331,aes_331}` | throwaway probes (footnote 1); read only this session; untouched |
| `corpus/lib/openssl-*/` | five frozen trees; untouched |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC; no apt activity this session |

## 8. Commit list for this hand-off

- `7945efd` — `docs: tables doc v7 — static-PIE decision (keep PIE, image_base); config label made an explicit §9 field; prog_opt/lib_opt and label bullets rewritten; §10 v7 rows`.
- `86fdc53` — `docs: timetable — static-PIE box closed 18 Sept (image_base, 7945efd); prog_opt/lib_opt box names config; Window 5 schema box unconditional; Window 6 address-rebase box added`.
- `<F>` — `docs: 18 Sept log — static-PIE decision (T), config label, tables doc v7 and timetable recorded` (this file).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only. Push; then footnote 6(a) sync of this log, the timetable and the tables doc to the Windows side — *done <time> local* / *pending*.

## 9. Next

1. **`no-asm` probe subset in the generator config** (Window 3 box): which programs (≤5, AES and RSA fixtures first), static only, `lib_opt` `O0` against `3.5.8-O0-noasm`, `asm=false`, `probe: true`; carried under the `probe` flag or a separate manifest — decide which. Last design box before the generator itself.
2. **Generator config table** (§2 above): dev 12 rows, held-out 4 rows, probe rows; `config`, `library_build_id`, `prog_opt`, `linkage`, `stripped`; `-flto` handling for C11/C12 per the LTO provenance block.
3. **Carried from Window 2:** QED description JSON into `versions.txt` (one command; add the two venvs at the same time, §1 [rec]); ML-QED-Lite (ePrint 2026/1419) abstract/intro/conclusion skim under (R).
4. `des_ecb` verification against the frozen `3.5.8-O2` tree once the program exists.
5. Footnote 6(a) sync after `<F>` is pushed, if not already struck in §8.
