# CS 6727 Progress Log — 26 September 2026 (spec §3.3 ruled; `negative_nocrypto` passes (T); sources 15/15; Window 3 sources box closed)

Covers the chat of Fri 25 Sept 23:42 – Sat 26 Sept ~00:10 local, continuing from the 25 Sept second-sitting log's resume line ("Continue Window 3: program sources — `negative_nocrypto`"). One ruling (spec §3.3, before anything was written), one correction to the previous log that changes what the program's tempters mean (§2), one measurement — `negative_nocrypto` built and run against the frozen `3.5.8-O2` tree (T) — and two boxes closed: the sources box (15/15) and the three-rulings box. Two boxes added (generator handles a library-free program; out-of-vocabulary scoring rule), so the open count stays at 56. No library builds, no apt activity. **Provenance exception:** this source was drafted by Claude at your request after the walkthrough, sandbox-tested (three optimisation levels, UBSan, 17-row mutation set), and reviewed by you before the (T) run — the one program of the fifteen not written by hand, and the only one with no OpenSSL in it. The spec, timetable and this log were drafted by Claude from the chat and committed by you after review via `git diff --word-diff`, as on 24–25 Sept. Sandbox checks are GCC 13.3 / Ubuntu `libcrypto.a` 3.0.13 as in every previous log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`e178e01`), `corpus/generator.toml` (`5a81c82`, unchanged) and `corpus/programs/CS6727_Program_Sources_Spec.md` (`f3e8655`). Then state **"Continue Window 3: generator — first end-to-end run"** (§7 item 1): the generator box (build → functional check → manifest row, one program, twelve configurations) is the next open box and the first one that produces a manifest row — the `prog_opt`/`lib_opt`/`config` box closes on it. Window 4's pre-freeze decisions were due by **Sat 26 Sept** and are now concurrent (§7 item 2). Repo state at hand-off: **`4c819bf`** (this log) on top of `e178e01` (timetable), `f3e8655` (spec) and `65d2db9` (`negative_nocrypto.c`). `origin/master` is at `2ab0600` (the second sitting's four commits are pushed); this sitting's four are not until the push (§7 item 4).

---

## 1. Spec §3.3 ruling — CRC32 in, literal table, runtime-rebuild check [rec → accepted]

**Rule file checked first (V, `polymorf/findcrypt-yara`, `findcrypt3.rules`, master, fetched 25 Sept).** Three CRC32 rules: `CRC32_poly_Constant` (`ED B8 83 20`), `CRC32_table` (the first five table words), `CRC32_table_lookup` (an x86 instruction pattern). No rule matches the FNV-1a basis or prime, the MMIX LCG constants, or a generic 0..255 permutation (`DES_sbox` is a fixed 64-byte pattern). `9E3779B9` is in `RC6_Constants` — the §3.3 ban stands.

**Ruling.** In. Without CRC32 the negative fires nothing in the baseline rule set — its other tempters are invisible to findcrypt by construction — so Table 3a's negative row would read "0 false positives" for a reason that says nothing about discrimination. With it, findcrypt fires on a binary whose truth set is empty; the own detector is silent because the signature file has no CRC32 entry; and the row carries the rule-set-gap argument the Window 8 related-work box wants. Form: a literal `uint32_t C[256]` (a runtime-built table lives in `.bss`, invisible to a scanner) plus a rebuild from the polynomial at startup, compared entry by entry — verifies the typed values before the constant is pinned, and puts the polynomial in the image too, so both rules fire. Same literal-plus-check form for `T`, whose permutation claim is now tested (`seen[]`) rather than asserted in a comment. Spec §3.3 rewritten as the ruling.

**Dependency, not decided here.** The tempter is a Table 3a cell only under a stated rule for out-of-vocabulary reports — any report on the negative row counts as a false positive whatever its label, *or* reports are mapped onto `families` and unmapped ones dropped. New Window 7 box; the tables doc states it before any Table 3a cell exists, with the sentence that findcrypt reporting CRC32 is correct for findcrypt's scope and wrong for a CBOM's.

**No library call to force the link** [rec → accepted] — §2.

## 2. Correction to the 25 Sept second-sitting log §6 item 1: the static negative binary is library-free

That item said a static `negative_nocrypto` "carries every library-wide constant and symbol count measured this week with an empty truth set." It does not. The linker extracts an archive member only to resolve an undefined symbol; a program with no OpenSSL reference has none, so `libcrypto.a` on the link line contributes zero members. Measured before the program was written (sbx, the step 4B link line, Ubuntu `libcrypto.a` 3.0.13):

| Probe | size | `libcrypto.a(` map lines | `DH_` / `ECDSA_` / `SHA256_` / `AES_` / `ossl_ffc_` / `OPENSSL_` | ffdhe2048 low-word hits (§3.13 byte order) | `strings \| grep -c OpenSSL` |
|---|---|---|---|---|---|
| `printf("PASS")` only, archive on the line | 15,960 B | **0** | 0 / 0 / 0 / 0 / 0 / 0 | **0** | 0 |
| same + one call, `OPENSSL_version_major()` | 5,127,536 B | 7,419 | **41 / 14 / 4 / 5 / 40** / 87 | **1** | 49 |

The control row's chain, from the map: `cversion.o` ← `info.o` ← `o_str.o`, `threads_pthread.o`, `x86_64cpuid.o`, `bio_print.o` … — one version query pulls the init chain and, with it, the default provider. Its counts are the library-wide numbers exactly (`AES_` 5 included — 25 Sept second-sitting §6 item 2's cross-check now has sbx evidence; the (T) one-liner is still open, §7 item 3).

**Dynamic rows.** With `libcrypto.so.3` passed by path and unreferenced, `--as-needed` drops the `NEEDED` entry. sbx: dropped by default (Ubuntu's specs carry `--as-needed`); `-Wl,--no-as-needed` keeps it with zero imports. Claude predicted Kali (Debian-based) would keep it by default; **wrong** — (T) `gcc -dumpspecs | grep -c as-needed` → 3, and the C1-shape link of the committed program shows `NEEDED libc.so.6` only (§3). So all twelve `negative_nocrypto` binaries contain no library code, no library constant and no reference to the library.

**Ruling that follows.** Keep the program crypto-free; no "harmless" library call to make the link real [rec → accepted]. The negative row then tests one thing — does the detector fire on hand-rolled hash/table code in a binary with no crypto at all — and the "library linked, nothing reachable" case stays where it already is, in every other static row via `linked_not_reachable`. A version call would have turned the negative into a second copy of that experiment. Spec §3.14 records the finding; the generator consequences (zero-member maps, no `NEEDED` requirement) are a new Window 3 box.

## 3. `negative_nocrypto` (T) — fifteenth program source

**Walkthrough** (Claude, before the file): headers, literal data, self-checks before pinning, the three stages each feeding the compare, the draft-1 `EXPECTED = 0` rule, sbx step and mutation set — as recorded in the spec row. You then asked for the file; it was written to that walkthrough.

**Source:** `corpus/programs/negative_nocrypto.c`, `65d2db9`, 9,688 bytes, 176 lines, sha256 `eab775adf3a6ac701b55c8bcdc2ea4baf667b920e5559423ef4108d1b9feefb9`. Two headers. Three literal tables (`T`, `C`, `EXPECTED`); `T` checked against its formula and for duplicates, `C` against a runtime rebuild, both before the compare; LCG → FNV-1a-64 over the raw buffer → CRC-32 over `T[buf[i]]` → `rotl64(A,23) ^ rotl64(B,41) ^ (A ^ B)`, `mix ^= rotl64(mix,17)`; one compare; PASS line with no parameters. No `reported`, no `ERR_*`, no frees.

**Sandbox (GCC 13.3):**
- Greps: `openssl.h`/`EVP_`/`ERR_` 0; `9e3779b9` 0; `\n\n` 0.
- Draft 1 with `EXPECTED = 0`: `negative_nocrypto: result 3abfcba18e3299ed does not match pinned constant`, exit 1 — the compare is live; pinned.
- `-Wall -Wextra` silent at `-O0`, `-O2`, `-O2 -flto`; identical output at all three; `-fsanitize=undefined` clean; five passes; 1 ms; stdout one line, stderr 0 bytes; map 0 `libcrypto.a(` members and `nm` 0 at every level.
- Tempter survival, bytes counted in the image: `-O0` / `-O2` / `-O2 -flto` each FNV basis 1, FNV prime 1, `T` 1, `C` 1, polynomial 2, LCG multiplier 1; sizes 16,224 / 16,200 / 16,176 B.

**Build and run** (T, outputs under the ignored `test/negative_nocrypto/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a
$ sha256sum corpus/programs/negative_nocrypto.c
eab775adf3a6ac701b55c8bcdc2ea4baf667b920e5559423ef4108d1b9feefb9  corpus/programs/negative_nocrypto.c
$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/negative_nocrypto/negative_nocrypto.map -o test/negative_nocrypto/negative_nocrypto corpus/programs/negative_nocrypto.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
$ for i in 1 2 3 4 5; do ./test/negative_nocrypto/negative_nocrypto; echo "exit=$?"; done
negative_nocrypto PASS
exit=0
negative_nocrypto PASS
exit=0
negative_nocrypto PASS
exit=0
negative_nocrypto PASS
exit=0
negative_nocrypto PASS
exit=0
$ time test/negative_nocrypto/negative_nocrypto
negative_nocrypto PASS

real    0m0.001s
user    0m0.001s
sys     0m0.000s
$ file test/negative_nocrypto/negative_nocrypto
test/negative_nocrypto/negative_nocrypto: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=7c5da1cbf9dae0ce9232483db1958b993f0551f6, for GNU/Linux 3.2.0, not stripped
$ ldd test/negative_nocrypto/negative_nocrypto | grep -i crypto; echo "grep_exit=$?"
grep_exit=1
$ for p in DH_ ECDH_ ECDSA_ EC_ SHA256_ AES_ ossl_ffc_ OPENSSL_; do printf "%-10s %s\n" "$p" "$(nm test/negative_nocrypto/negative_nocrypto | grep -c " T $p")"; done
DH_        0
ECDH_      0
ECDSA_     0
EC_        0
SHA256_    0
AES_       0
ossl_ffc_  0
OPENSSL_   0
$ grep -c 'libcrypto.a(' test/negative_nocrypto/negative_nocrypto.map
0
$ ls -l test/negative_nocrypto/negative_nocrypto | awk '{print $5}'
16136
$ python3 -c "print(open('test/negative_nocrypto/negative_nocrypto','rb').read().count(bytes.fromhex('ffffffffffffffff975c286138426b88faefb2c1264af3c6')))"
0
$ gcc -dumpspecs | grep -c as-needed
3
$ gcc -O2 -Wall -o test/negative_nocrypto/negative_nocrypto_dyn corpus/programs/negative_nocrypto.c corpus/lib/openssl-3.5.8-O2/libcrypto.so.3 -lpthread -ldl && readelf -d test/negative_nocrypto/negative_nocrypto_dyn | grep NEEDED
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
```

Compiler silent. Both hashes match in full. Five passes; a PASS on Kali means the constant `3abfcba18e3299ed` came out there too (the only path to the line) — the sbx pin is the pin, no library code involved. **1 ms**, the fastest in the set. **All eight prefix counts 0** — the first binary this week without the library-wide numbers; map 0 members; 16,136 B (sbx 16,200); no ffdhe2048 prime. `--as-needed` in Kali's default specs; the dynamic link carries `libc.so.6` only.

**Mutation set (sbx, -O2, on `eab775ad…`):** 17 rows, all exit 1, nothing on stdout.

| Mutation | stderr | Reading |
|---|---|---|
| `A` (FNV) removed from the mix / `B` (CRC) removed / substitution removed (raw `buf` into the CRC) | `result … does not match pinned constant` (a different value each) | each stage is load-bearing |
| rotate 23 → 24 / 41 → 40 / final `mix ^= rotl64(mix,17)` removed | same | each rotate is load-bearing |
| seed last nibble changed / LCG `>> 56` → `>> 0` / FNV prime altered / `EXPECTED` off by one | same | inputs and the pin are live |
| `T[1]` altered, check in | `T[1] does not match (i*167 + 13) & 0xff` | the formula check catches a typo before a pin would |
| `T[1]` altered, formula check removed | `T is not a permutation (duplicate at 24)` | the second check catches it |
| `T[1] = T[0]`, formula check removed | `T is not a permutation (duplicate at 1)` | |
| `C[1]` altered, check in / check removed | `C[1] does not match the CRC-32 table` / `result … does not match` | the rebuild check, then the pin |
| compare inverted (`==`) | `result 3abfcba18e3299ed does not match` | loud on the correct program; with a wrong pin it would be the silent pass — the draft-1 `EXPECTED = 0` run is that row's guard |
| `EXPECTED = 0` (the draft-1 state) | `result 3abfcba18e3299ed does not match` | the pinning line |

**Commit:**

```
$ git status --short
?? corpus/programs/negative_nocrypto.c
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/negative_nocrypto.c
$ git ls-files -s corpus/programs/negative_nocrypto.c
100644 fda2cfd29953cb1a6d96393eb4e4526bea5286c0 0       corpus/programs/negative_nocrypto.c
$ git commit -m "corpus: negative_nocrypto.c"
[master 65d2db9] corpus: negative_nocrypto.c
 1 file changed, 176 insertions(+)
 create mode 100644 corpus/programs/negative_nocrypto.c
$ git log -3 --oneline
65d2db9 (HEAD -> master) corpus: negative_nocrypto.c
2ab0600 (origin/master) docs: 25 Sept second-sitting progress log
4e91a40 docs: CS6727_Timetable.md
```

The two accepted `/home/` lines only; `100644`. The message lacks the `programs/`, as `3dd791f` and `27f8238` did. `origin/master` at `2ab0600` shows the second sitting's four commits pushed — that log's own hash is `2ab0600`.

## 4. Spec (commit `f3e8655`)

Drafted by Claude from the chat on a copy of the `3dd791f` text, reviewed by you via `git diff --word-diff`. Header 15/15 with the provenance exception; §1 item 3 (the negative needs neither flag nor fallback), item 5 (thirteen `["default"]`, the negative makes no OpenSSL call), item 6 (tempters feed the compare); `negative_nocrypto` row rewritten from the committed file; **§3.3 rewritten as the ruling** (the (V) rule list, the literal-plus-check form, the scoring-rule dependency, tempter survival); §3.13 gains the one-sentence pointer; **new §3.14** (an unreferenced archive contributes nothing; `--as-needed` on both machines; the crypto-free reading of the row; the two generator consequences); §4 item 4 closes.

## 5. Timetable (commit `e178e01`)

Drafted by Claude, reviewed and committed by you. Date line 25 → 26 Sept. Two boxes closed, two added — open boxes **56**, unchanged.

- Sources box: **[x]** 15/15, 26 Sept, the (T) facts.
- Three-rulings box: **[x]**, §3.3 ruled 26 Sept.
- **New Window 3 box:** generator handles the library-free program (zero-member map; no `NEEDED` requirement on dynamic rows), exercised on the negative's C1 and C3 rows in the first end-to-end run.
- Window 4 findcrypt box **extended**: the same rule-set run against `test/negative_nocrypto/negative_nocrypto`, pre-registered `CRC32_table` + `CRC32_poly_Constant` and nothing else.
- **New Window 7 box:** the out-of-vocabulary scoring rule in the tables doc before any Table 3a cell.

## 6. Corrections

- **25 Sept second-sitting log §6 item 1** — "carries every library-wide constant and symbol count" is wrong; the static negative binary carries none of them (§2, spec §3.14). Its sbx step ("compile, run, pin the constant, then the mutation set") held.
- **Claude, this chat — Kali and `--as-needed`.** Predicted Kali's gcc would keep an unreferenced `NEEDED libcrypto.so.3` because Debian's gcc has historically not defaulted `--as-needed`; (T) shows `--as-needed` in Kali's specs and `libc.so.6` alone. Stated as a guess at the time and marked (T)-pending; recorded so the log's dynamic-row sentence stands on the measurement.
- **Convention change, this chat.** The 21–25 Sept convention was that you write every source by hand. You asked for this one after the walkthrough and Claude drafted it; the spec header, the timetable box and this log say so. It is the only program with no OpenSSL and no template, and the sbx evidence (three levels, UBSan, 17 mutations) and the (T) run are the same as for the fourteen.
- **Claude, this chat — the hex check.** The first ffdhe2048 hex probe used the RFC's byte order reversed per word and found 0 hits in the control binary; re-run in the spec §3.13 file byte order (`ffffffffffffffff 975c286138426b88 faefb2c1264af3c6`) → 1. The table in §2 is the corrected run. `xxd` is absent in the sandbox; the Python one-liner in §3 is the portable form and is what the (T) line used.

## 7. Next

1. **Window 3: generator — first end-to-end run** for one program, twelve configurations (build → functional check → manifest row); paste the first manifest row (closes the `prog_opt`/`lib_opt`/`config` box). Use `negative_nocrypto` as one of the two programs in that run so the new library-free box is exercised at the same time — its C3 row must write `linked_not_reachable: []` and its C1 row must pass whatever dynamic-row check exists. Then the `linked_not_reachable` box and the 15/15-at-C1-and-C8 box.
2. **Window 4 is due today** (Sat 26 Sept): decisions 10 and 11, the findcrypt/kionactf run (now including the negative probe binary), the `-DOPENSSL_AES_CONST_TIME` probe or its declination, the instructor scope answer or escalation, the CCC/NSF skim. Window 5's freeze target is also today with the 3 Oct hard limit; the generator run in item 1 is on the critical path to it.
3. **[rec] `AES_` cross-check** (T, one command): `nm test/dh_agree/dh_agree | grep -c ' T AES_'` → expect 5 (sbx control row in §2 already gives 5 on 3.0.13 from a program that touches no cipher).
4. **Push** `65d2db9`, `f3e8655`, `e178e01`, `4c819bf` to `origin/master` (the second sitting's four are already there — `origin/master` was at `2ab0600` when `65d2db9` landed). Footnote 6(a) sync of this log, the timetable, the spec and `negative_nocrypto.c` to the Windows side.
5. Open from earlier logs, unchanged: `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`; `step4b/scan_sigs.py` shebang check; 21 Sept log §7 items 4–6; the optional `composite_tls.c` and config-comment touches (25 Sept second-sitting §6 items 6–7). Optional, next config commit: the `negative_nocrypto` comment could gain `(no OpenSSL calls; library-free on every row — spec §3.14)`.
6. Reads still open in Window 3: ML-QED-Lite skim; Näther SLR; Hasan et al.; the QED cryptolib JSON box.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/negative_nocrypto.c` | `65d2db9`; passes against `3.5.8-O2` (T, §3) |
| `corpus/programs/` other fourteen sources | unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `f3e8655` |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `e178e01` |
| `docs/CS6727_Timetable_Closed.md` | `48023da`; unchanged; not uploaded to chats |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged — the Window 7 scoring-rule box is its next edit |
| `docs/CS6727_Progress_Log_2026-09-25b.md` | `2ab0600`; §6 item 1 corrected here (§6) |
| `docs/CS6727_Progress_Log_2026-09-26.md` | this file, `4c819bf` |
| `test/negative_nocrypto/` | static binary + `.map`, `negative_nocrypto_dyn`; ignored, not committed |
| `test/composite_tls/`, `test/dhparam_gen/`, `test/ecdh_agree/`, `test/dh_agree/`, `test/ecdsa_sign/` | unchanged |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked, §3) |
| `.git/config` | `core.fileMode = false` (unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 9. Commit list for this hand-off

- `65d2db9` — `corpus: negative_nocrypto.c` (message lacks the `programs/`)
- `f3e8655` — `corpus: programs/CS6727_Program_Sources_Spec.md` (15/15; §3.3 ruled; §3.14 added; message lacks the `programs/`, as before)
- `e178e01` — `docs: CS6727_Timetable.md`
- `4c819bf` — `docs: 26 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`. The `TBD-*` placeholders in this file, the spec and the timetable are filled in as each commit lands (source first, then spec, then timetable, then this log with its own hash amended in, as on 25 Sept).
