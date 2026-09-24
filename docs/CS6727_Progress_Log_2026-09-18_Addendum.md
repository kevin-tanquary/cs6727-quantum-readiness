# CS 6727 Progress Log — 18 September 2026, Addendum (generator config table: `corpus/generator.toml` committed; tables doc v9; Window 3 probe box closed)

Addendum to `CS6727_Progress_Log_2026-09-18.md` (first and second edits), which is left as committed. Covers the third chat of Fri 18 Sept, ~19:35–22:05 local: the generator config table (second-edit §10.7 item 1) written end to end, checked, and committed as `corpus/generator.toml`; the tables doc taken to v9 and the timetable updated on the same evening. Design decisions plus one sandbox format check; no measurements, no builds, no compiles, no apt activity. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container — a syntax or format check, not a result. **(R)** = extracted from the cited paper's text. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat; a design decision, not a measurement.

**To resume in a new chat:** upload this addendum, the repo copies of `CS6727_Timetable.md` (18 Sept, third edit, `a0702ca`), `CS6727_QuantumReadiness_Empty_Results_Tables.md` (v9, `f1332fb`) and `corpus/generator.toml` (`10a124b`), then state **"Continue Window 3: program sources"** (§12 item 1). The main 18 Sept log is needed only for the static-PIE evidence (§1 there) and the probe-subset reasoning (§10 there); the 14 Sept log only for the build details. Repo state at hand-off: **`<K>`** on `origin/master` (this addendum), on top of `a0702ca` (timetable, third edit), `f1332fb` (tables doc v9), `10a124b` (`corpus/generator.toml`), and the 18 Sept log's second-edit commit.

---

## 1. What this chat closed and what it did not

**Closed:** the Window 3 `no-asm` probe box — by the standing rule it closes on the artifact, and the five probe rows are now the `probes` array of the committed config (`10a124b`). Also closed on the way: the `binary_id` convention (second-edit §10.5, open since the first edit), and the `3.5.8-LTO` fat-object check the first edit deferred to config time.

**Still open, as designed:** the `prog_opt`/`lib_opt`/`config` box closes on the generator's *first manifest row*, not on the config; the box text now names the file. The "15/15 program sources" box is half done — every program's truth set is in the config, no source exists yet.

## 2. Format and the `[builds]` lookup [rec → accepted]

TOML, one file, `corpus/generator.toml`, read with the stdlib `tomllib`. Chosen over JSON because the file is hand-written and has to carry its own comments (the held-out C1 exception, the slim-LTO link note, the coin-flip slot); JSON forbids them and the documentation would end up in a second file. `jsonschema` stays for `manifest.jsonl`, which the generator writes. `tomllib` needs Python ≥ 3.11 — **still to be confirmed in `$HOME/cs6727/.venv` (T)**; the sandbox check ran on 3.11.15 (sbx). Fallback if the venv is older: JSON with `_comment` keys.

`[builds]` is keyed on `library_build_id` and is the one source of `library_version`, `lib_opt`, `lto`, `asm` and `path` — the lookup the v7 §9 `lib_opt` bullet requires, never a parse of the id string. Directory names confirmed against `ls corpus/lib/` (pasted in chat): all five match `corpus/lib/openssl-<id>`. One addition: `libcrypto_sha256` per build, full length from `corpus/lib-provenance.txt`, and the generator hashes `<path>/libcrypto.a` before the first link and refuses to run on a mismatch — the cheapest enforcement of §3.1's "never rebuilt in place".

| `library_build_id` | `libcrypto.a` sha256 |
|---|---|
| `3.5.8-O0` | `b4ad71dcd5f6f6d2a8e5a1b01fdaf19c18d32b52c72fbc9dee6788dd948f0b11` |
| `3.5.8-O2` | `02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1` |
| `3.5.8-LTO` | `94aa0e32ff485db03320744a002db9b427047a1c61ece2d2d684b9068a0bd236` |
| `3.3.1-O2` | `56b241eeefbbd184c9d80d9ba4dc24f54e59073738995d3c26c7d3012dbe52cc` |
| `3.5.8-O0-noasm` | `1f63ada9d421c36612f40deca0dd4dd5e82089156d395a1400fc25b2c967a8b2` |

A top-level `image_base = "0x100000"` (main log §1) sits beside it; the generator writes it onto every row.

## 3. Slim LTO archive — C11/C12 link through the gcc plugin

From the `3.5.8-LTO` provenance block (pasted in chat): configure line `perl ./Configure linux-x86_64 no-module enable-legacy no-docs no-tests -O2 -flto` with `AR=gcc-ar RANLIB=gcc-ranlib`; **no `-ffat-lto-objects`**. The archive's objects are slim — the `.gnu.lto_*` sections the block reports are the only code in them — so a static link against it cannot be done by plain `ld`: the program is compiled `-flto` and the final link is `gcc -flto`, which loads the plugin (`gcc-ar` indexed the archive, so the plugin can read it). Encoded in the config's `[prog_opt.LTO]` (`cflags ["-O2", "-flto"]`, `ldflags ["-flto"]`), not in generator code.

Two notes from the same block, recorded so nobody "fixes" them: the CFLAGS line reads `-Wall -O3 -O2 -flto` — Configure's own `-O3` precedes the requested `-O2`, last flag wins, the "`-O` last" pre-check did its job (comment in the config). And for the Window 3 `linked_not_reachable` box: an LTO link's map carries `.lto_priv.N` / `.constprop.N` renames and folded functions, so the C11/C12 map extraction should match symbols by prefix. Flagged in tables doc v9 §10; handled when the annotation is written.

## 4. Lookups and the 16 config rows [rec → accepted]

`[prog_opt.O0]` / `[prog_opt.O2]` / `[prog_opt.LTO]` give the program-side flags; `[linkage.static]` adds `-static` and `-Wl,-Map={out}.map` (the map feeds §2.2) against `libcrypto.a`, `[linkage.dynamic]` links `libcrypto.so.3`; `[strip]` is `--strip-all`.

Three rulings, all explicit in the chat:
1. **`strip_of` is an explicit field, not inferred.** Stripped rows are not separate links; the generator copies the named unstripped twin (same split) and strips it. Inference by matching four fields was rejected as inference in a file whose point is to be declarative; the writer instead asserts the named twin matches on `library_build_id`, `prog_opt`, `linkage`, so a mistyped `strip_of` fails the run instead of pairing C4 with C1.
2. **`prog_opt = "LTO"` means the program is compiled `-O2 -flto`** — the only reading under which `prog_opt == lib_opt` holds on C9–C12.
3. **"Stripped" means `--strip-all`: `.symtab` and debug gone, `.dynsym` kept** — the precondition for Table 1's C2/C6/C10 question.

Rows: `configs`, 16 inline tables, `(split, config)` the row key. Dev C1–C12 on `3.5.8-O0` / `-O2` / `-LTO` with `prog_opt == lib_opt`, even labels `strip_of` the preceding odd label. Held-out C1/C5/C7/C8 all on `3.3.1-O2`; C1 is `prog_opt O0` with the exception commented in the file and the `prog_opt == lib_opt` assertion waived there only.

## 5. Probe rows

`probes`, five inline tables: `program` ∈ {`aes128_cbc`, `aes256_gcm`, `rsa_keygen`, `rsa_sign_pss`, `tdes_cbc`}, `config C3`, `split dev`, `library_build_id 3.5.8-O0-noasm`, `prog_opt O0`, `linkage static`, `stripped false`. `probe = true` comes from membership in the array; `asm`, `lib_opt`, `lto`, `library_version` from `[builds]` — which is what makes the writer's `probe == (asm == false)` a check rather than a tautology. The array's comment carries the per-family pre-registered result and the coin-flip note from the main log §10.2/§10.4. **These five rows are the artifact; the box is closed (timetable `a0702ca`).**

## 6. Ground-truth parameters and the `role` vocabulary [rec → accepted]

Rule: **the most-deployed value everywhere, varied only where a Table 5 row would otherwise be single-valued and the program list does not already contrast it.**

| Family | Programs | Value |
|---|---|---|
| RSA | `rsa_sign_pss`, `rsa_keygen` / `rsa_encrypt_oaep` | `modulus_bits` 2048 / **3072** |
| ECC | `ecdsa_sign`, `ecdh_agree`, `composite_tls` | `curve "P-256"` |
| DH | `dh_agree` / `dhparam_gen` | `group "ffdhe2048"` / `prime_bits 2048` |
| AES | `aes128_cbc` / `aes256_gcm` / `composite_tls` | `key_bits` 128 / 256 / 128, with `mode` |
| TDEA | `tdes_cbc` | `keying_option 3`, `mode "CBC"` |
| SHA-2 | internal on PSS, OAEP, ECDSA, composite; `sha256_digest` / `hmac_sha512` | `variant` SHA-256; SHA-256 / SHA-512 |

Impacts as stated in the chat: (1) Table 5 honesty — a single-valued row cannot tell recovery from assumption, so RSA carries one 3072 program; TDEA stays single-valued because the fix is a 16th program and every 240-count assertion would move; (2) the config is the contract and the C sources are written *to* it — where a value is visible at build time the generator should assert it against the row [rec]; (3) frozen after Window 5 — a truth correction is a one-line edit, a program change is an unfreeze; (4) realism — these are the target population's values.

**`dhparam_gen` corrected mid-chat:** my first draft put `ffdhe2048` on both DH programs. `dhparam_gen` *generates* a prime at runtime — there is no named group, and a source written to `ffdhe2048` would be a second `dh_agree`. Recorded as `prime_bits = 2048`, `role = "keygen"`. No table scores a DH parameter, so nothing downstream moves.

**`role` vocabulary** fixed at `sign`, `encrypt`, `keygen`, `agree`, `digest`, `mac`, `internal`, as a top-level `roles` array the writer validates against; `families` likewise. Impact: none on the harness or detector (neither reads truth); on the analysis script only `internal` is scored differently today, and `sign`/`agree` give Table 5's ECDSA-vs-ECDH row explicit truth instead of a program-name lookup. `composite_tls` carries one ECC entry, `role = "agree"` (the ECDHE half), and is excluded from that row — truth is a set keyed on family and the program also signs with ECC. **`mode`** recorded on symmetric entries (CBC / GCM / ECB) — not in the §9 example, scored nowhere, kept because it is what the source does and a CBOM would want it.

## 7. `[[programs]]` — 15 entries, and the denominator error they exposed

Each entry: `name`, `source = "corpus/programs/<name>.c"`, `providers` (`["default"]`; `["default", "legacy"]` on `des_ecb` per Table 6 ⚠; `[]` on `negative_nocrypto` with `truth = []` and the §4 "must be non-trivial" note), `truth = [{ family, role, params }]`.

**Counting the entries gave SHA-2 6, RSA 3, ECC-P256 3, AES 3, DH 2, DES 1, TDEA 1 = 19** — the total §4 states. But §4's "Thin rows" line and Table 2's `d` column read RSA **5**, ECC **4**, which sum to 22. You identified the mechanism: the wrong values are the §4 *Pairs* column summed over each family's own rows — RSA 2 + 2 + 1, ECC 2 + 1 + 1 — instead of a count of the rows the family appears in. The two methods agree wherever every row has Pairs = 1 (AES, DH, DES, TDEA), and SHA-2 was counted by rows, which is why only RSA and ECC were off: they are the families whose programs pull in a second primitive, the §2.1 case. No scoring impact — the analysis script derives `d` from the manifest — but the doc is what a reader checks the tables against. Fixed in v9 (§10 below). Consequence noted there: at d = 3 one RSA miss moves the cell 33 points, so RSA is now at least as strong a candidate as DH for an extra program before freeze.

## 8. Writer rules and `binary_id` — decisions A, B, C [rec → accepted]

Eleven rules, listed as a comment block above `[writer]` in the config and as a §9 bullet in tables doc v9. Rules 1–7 and 10–11 collect earlier decisions (hash guard §2; `prog_opt == lib_opt` main log §2; derived-field and `probe == (asm == false)` checks main log §10.6; `strip_of` twin §4; vocabularies §6; unique ids main log §10.5; counts main log §10.3; `image_base` cross-check main log §1). Three rulings tonight:

- **A. Gate on the functional check at write time.** A failing binary gets no manifest row (`require_functional_pass = true`), so the 240-count assertion doubles as a build-health check — a failed program shows up as 239 and stops the run, rather than as a row marked `fail` that silently thins a cell. The binary and its build log stay on disk.
- **B. The writer computes `sha256` and `size_bytes`** from the file as written, in the same code — one source for the freeze manifest, no later hashing pass that could run against a different file.
- **C. `binary_id = "{library_build_id}__{program}__{config}"`.** Satisfies both §10.5 constraints: held-out C1 vs C5 separate on the third part, a probe vs its dev C3 twin on the first. `__` because build ids contain `.` and `-` and program names contain `_`; the double underscore is the one token none of the parts uses, so the id splits back. `split` is not in the id — `library_build_id` implies it. Primary key of `results.jsonl` and the resumable harness, fixed before the first result exists.

Asked in chat why the held-out pair differs on the last part and the probe pair on the first: because those are the two collision cases, one pinned by `config`, the other by `library_build_id`; drop either part and one pair collides. The three-part id is the smallest that satisfies both.

## 9. Sandbox check (sbx) — one real TOML error found and fixed

The assembled file was parsed with `tomllib` in the sandbox (Python 3.11.15) with the static writer rules mirrored in a few lines of Python. **First pass failed: `KeyError: 'configs'`.** Cause: `configs`, `probes`, `roles` and `families` were bare keys placed *after* the `[strip]` header, so TOML filed them as `strip.configs` etc. — a bare key belongs to the most recent table header, and top-level keys must precede the first one. Fixed by moving the four to the top of the file, under `image_base`, with a comment stating the rule so nobody moves them back. Second pass:

```
python 3.11.15
top-level keys: builds, configs, families, image_base, linkage, probes, prog_opt, programs, roles, strip, writer
builds: 3.3.1-O2, 3.5.8-LTO, 3.5.8-O0, 3.5.8-O0-noasm, 3.5.8-O2
configs: 16  dev: 12  heldout: 4      probes: 5   programs: 15
pairs: RSA 3, SHA-2 6, ECC-P256 3, DH 2, AES 3, DES 1, TDEA 1   total 19
binaries: 240 + 5
ids: 245  unique: 245
heldout pair: 3.3.1-O2__rsa_sign_pss__C1 | 3.3.1-O2__rsa_sign_pss__C5
probe pair:   3.5.8-O0__aes128_cbc__C3   | 3.5.8-O0-noasm__aes128_cbc__C3
split-back:   ['3.5.8-O0-noasm', 'tdes_cbc', 'C3']
rules 2,4,5,6,7 hold statically; row key (split,config) unique
```

Rules 1, 3 and 8–11 need a build and are not checkable from the file. This is a format check on the file's own contents, not evidence about any binary. The `tomllib` import in the real venv is still (T)-pending (§12 item 2).

## 10. Tables doc v9 (commit `f1332fb`)

No table cell or corpus change beyond the corrected denominators. Supersedes v8 only in §§4, 7 (Tables 2 and 5), 9, 10:
- **Header:** v9 line.
- **§4 "Thin rows":** RSA 3, ECC 3 with the Pairs-column mechanism in a parenthetical; the RSA-as-candidate sentence added beside the standing DH advice; new "Ground-truth parameters" paragraph with the §6 values and the frozen-after-Window-5 rule.
- **Table 2:** `d` column 3 / 3; note that `d` is derived from the manifest.
- **Table 5:** RSA row labelled "(2048 ×2, 3072 ×1)"; TDEA row marked single-valued; new "Single-valued rows" paragraph — TDEA and **EC curve identity** read as "did not contradict"; ECDSA-vs-ECDH scores from `role`, `composite_tls` excluded. The EC-curve marking is the corollary of the §6 ruling "P-256 everywhere, fixed by the family name" (accepted in chat), applied to how the cell is read; not a separate decision.
- **§9:** both example `binary_id`s now `3.5.8-O2__rsa_sign_pss__C8`; `role` bullet rewritten with the vocabulary, `mode`, and "neither harness nor detector reads it"; `binary_id` bullet closes with the format and the two verified pairs; `functional_check` bullet gains the write-time exclusion (decision A); new "Manifest writer rules" bullet, 1–11; the config-file bullet names `corpus/generator.toml` and the slim-LTO consequence.
- **§10:** "18 September - v9 (third edit)", eight rows.

## 11. Timetable (commit `a0702ca`)

- Header: third-edit clause.
- Window 3: tables doc v9 box added and ticked (`f1332fb`); `prog_opt`/`lib_opt` box names the config file and its commented held-out C1 row, still closes on the first manifest row; **`no-asm` probe box ticked** citing `10a124b` and §5 here; "15/15 program sources" box reworded — truth-set half done, sources outstanding.

## 12. Corrections (this addendum)

- Tables doc v4–v8 §4 and Table 2 — RSA 5 / ECC 4 denominators; corrected to 3 / 3 in v9 (§7 above).
- Tables doc v8 Table 5 — TDEA and EC-curve rows not marked single-valued; both marked in v9 (§10). The EC-curve row was single-valued from v2 onward (one curve, §2.4) without the table saying so.
- Tables doc v5–v8 §9 example — `binary_id` `openssl35_…` format; replaced in v9 by the ruled format.
- This chat, first draft of the parameter table — `dhparam_gen` with `group = "ffdhe2048"`; corrected to `prime_bits = 2048` before the config was written (§6).
- This chat, first assembled `generator.toml` — four top-level keys placed after a table header; caught by the sandbox parse, fixed before commit (§9). Recorded because it is the kind of error a hand edit could reintroduce.
- Main 18 Sept log, first edit §2 ("check the `3.5.8-LTO` provenance block for fat objects before writing the config") — checked (§3); slim.
- Main 18 Sept log, second edit §10.7 items 1–2 — done; superseded by §13 here.
- A third-edit rewrite of the main 18 Sept log was drafted in this chat and **discarded** in favour of this addendum; the main log stays at its second-edit commit. Its resume line ("Start Window 3: generator config table") is superseded by the one in this header.

## 13. Next

1. **Window 3: program sources** — 15 C files under `corpus/programs/`, each written *to* its `[[programs]]` entry (§6 values; providers per Table 6); port OpenSSL's own examples per §4. `des_ecb` first against the frozen `3.5.8-O2` tree (carried box). Where a value is visible at build time, assert it against the config row [rec].
2. **(T) `python3 -c "import tomllib"` in `$HOME/cs6727/.venv`** — the one precondition the config's format rests on that was checked only in the sandbox.
3. **Manifest writer** — implements rules 1–11 from the config's comment block; the `prog_opt`/`lib_opt` box closes on its first row, pasted into the log.
4. **`linked_not_reachable` extraction** — prefix matching for LTO maps (§3).
5. **Carried from Window 2:** QED description JSON into `versions.txt` (add the two venvs at the same time); ML-QED-Lite (ePrint 2026/1419) skim under (R).
6. Footnote 6(a) sync of this addendum, the timetable, the tables doc and `corpus/generator.toml` to the Windows side after `<K>` is pushed — *done <time> local* / *pending*.

## 14. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/generator.toml` | committed `10a124b`; parses under `tomllib` 3.11 (sbx); venv check pending (T) |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v9, committed `f1332fb` |
| `docs/CS6727_Timetable.md` | 18 Sept third edit, committed `a0702ca` |
| `docs/CS6727_Progress_Log_2026-09-18.md` | unchanged since its second-edit commit |
| `docs/CS6727_Progress_Log_2026-09-18_Addendum.md` | this file, `<K>` |
| `corpus/programs/` | does not exist yet |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (listing pasted in chat) |
| `apt-mark showhold` | six holds, unchanged since 15 Sept UTC; no apt activity this session |

## 15. Commit list for this hand-off

- `10a124b` — `corpus: generator.toml — TOML config driving the generator (tables doc v8 §9); [builds] lookup for the five frozen builds with libcrypto.a sha256 guard; prog_opt/linkage/strip lookups, LTO rows link via gcc -flto (slim archive); 16 config rows (12 dev + 4 heldout, strip_of explicit); 5 no-asm probe rows — closes the Window 3 probe box; 15 programs with truth sets and parameters; writer rules 1–11; binary_id = {library_build_id}__{program}__{config}`.
- `f1332fb` — `docs: tables doc v9 — §4/Table 2 denominators RSA 5→3, ECC 4→3 (Pairs column summed, not row count); Table 5 TDEA and EC-curve rows single-valued, RSA 3072 rationale; ground-truth parameters in §4; §9 binary_id {library_build_id}__{program}__{config}, role vocabulary, writer rules 1–11, corpus/generator.toml named; §10 v9 rows`.
- `a0702ca` — `docs: timetable — no-asm probe box closed 18 Sept (corpus/generator.toml, 10a124b); prog_opt/lib_opt and program-sources boxes name the config file; tables doc v9 box ticked (f1332fb)`.
- `<K>` — `docs: 18 Sept log addendum — generator config table written, checked (sbx) and committed; decisions A–C; denominator correction; tables doc v9 and timetable recorded` (this file).

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only.
