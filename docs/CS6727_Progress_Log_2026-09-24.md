# CS 6727 Progress Log — 24 September 2026 (`ecdsa_sign` passes (T); sources 10/15; spec §3.7 ruled)

Covers the chat of Wed 24 Sept 11:59 – ~16:10 local, continuing from the 23 Sept log's resume line ("Continue Window 3: program sources — `ecdsa_sign`"). One measurement — `ecdsa_sign` built and run against the frozen `3.5.8-O2` tree (T) — and one ruling, spec §3.7, taken on a sandbox probe and confirmed on the frozen build with a hand-built probe under `test/`. No library builds, no apt activity. You wrote the source by hand; Claude ran the §3.7 probe first, walked the differences from `rsa_sign_pss.c`, reviewed three drafts, and compiled and mutation-tested each in the sandbox. Sandbox checks are GCC 13.3 / OpenSSL 3.0.13 as in every previous log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`ab60368`), `corpus/generator.toml` (`5a81c82`), `corpus/programs/CS6727_Program_Sources_Spec.md` (`4f3ddb1`) and `corpus/programs/ecdsa_sign.c` (`22ccbb0` — the template for `ecdh_agree`: its EC keygen block is reused twice and the sign/verify block is replaced by a derive block). Then state **"Continue Window 3: program sources — `ecdh_agree`"** (§7 item 1). The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`287630b`** (this log) on top of `ab60368` (timetable), `4f3ddb1` (spec), `22ccbb0` (`ecdsa_sign.c`) and `3d43d0e` (23 Sept log). `origin/master` is at `3d43d0e` until the push (§7 item 5).

---

## 1. Spec §3.7 ruling: `curve` is assert-then-literal on the group name [rec → accepted]

**Sandbox probe** (sbx, OpenSSL 3.0.13), run before the walkthrough:

| Question | Result |
|---|---|
| Group read-back on a key generated with `OSSL_PKEY_PARAM_GROUP_NAME = "P-256"` | `EVP_PKEY_get_group_name` → **`prime256v1`**; `EVP_PKEY_get_utf8_string_param` on the same key → same; the macro expands to `"group"` |
| `EVP_PKEY_is_a` | `"EC"` = 1, `"id-ecPublicKey"` = 1, **`"P-256"` = 0, `"prime256v1"` = 0** — `is_a` answers the key *type*; it cannot carry the curve |
| Per-curve sizes | P-256: bits 256, `EVP_PKEY_get_size` 72, sign size query 72. P-384: 384 / 104 / 104. P-521: 521 / 139 / 139. **secp256k1: 256 / 72 / 72** — bits and size do not separate secp256k1 from P-256; the group-name compare is the only evidence for the curve |
| `EVP_PKEY_CTX_set_group_name(kctx, "prime256v1")` | works; reads back `prime256v1` |
| Misspelt group `"P-255"` | `EVP_PKEY_CTX_set_params` returns **1**; keygen returns 0 with `group_new_from_name:invalid curve` on the stack — loud, unlike §3.10's `bits` |
| Keygen with no group | 0, empty stack (23 Sept log §2) |
| Normalising via OpenSSL's tables | `EC_curve_nid2nist(OBJ_sn2nid("prime256v1"))` → `"P-256"`, but `OBJ_sn2nid("P-256")` = 0 (the NIST name is not in the OBJ table) and the route needs `<openssl/ec.h>` + `<openssl/objects.h>` and two classic-API calls in every ECC image |

**Ruling:** assert-then-literal, the `mode`/`variant` pattern. The key assert is `EVP_PKEY_is_a(pkey, "EC")`, `EVP_PKEY_get_bits == 256`, `EVP_PKEY_get_group_name` succeeds, and the name is `prime256v1` **or** `P-256`; then the literal `curve=P-256` is printed. The table route was declined (headers and classic calls the RSA programs avoided; breaks if the NIST name ever comes back). The row's "normalise `prime256v1` to `P-256`" note is replaced.

**Confirmed on the frozen build (T):** `test/ecdsa_sign/gname_probe.c` (hand-built, ignored, footnote 6(g)) — the same `OSSL_PARAM` keygen as the corpus program, printing the read-back:

```
gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -o test/ecdsa_sign/gname_probe test/ecdsa_sign/gname_probe.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
./test/ecdsa_sign/gname_probe
OpenSSL 3.5.8: get_group_name -> "prime256v1"; is_a P-256=0
```

**Alias ruling [rec → accepted]:** both spellings stay in the compare. 3.5.8 never produces `P-256`, so the second spelling is unused headroom; it cannot admit a wrong curve (the secp256k1 mutation row, §2), and trimming it would mean re-testing a file that had already passed.

## 2. `ecdsa_sign` (T) — tenth program source

**Further sandbox probes** (sbx), beyond §1:

- ECDSA sign context gettables: `algorithm-id digest-size digest` only — no `pad-mode`, no `saltlen`. `digest` reads back `SHA2-256`. So `sp` disappears (both inits take `NULL`) and `gp` shrinks to the digest entry.
- Size query `EVP_DigestSign(mctx, NULL, &len, …)` returns **72** on a fresh context, every time, = `EVP_PKEY_get_size`. Actual DER length over eight runs: 70, 71, 71, 72, 71, 72, 71, 72; `sig[0]` = `0x30`, `sig[1]` = `siglen − 2` each time. Shorter (69 and below) is possible — a leading zero byte in *r* or *s*, ≈ 1 % per run — so no fixed lower bound is safe; the DER shape (`SEQUENCE` tag, short-form length byte) is exact on every run.
- Verify returns: good → 1; flipped message → **0 with an empty error stack** (PSS pushed two); signature minus its last byte → **−1**; good message on a stale context → 0 (§3.9 holds for ECDSA).

**Source:** `corpus/programs/ecdsa_sign.c`, `22ccbb0`, 4,473 bytes, 116 lines, sha256 `be2a7440892c5a211e76e5ecd75c88417edda449a0f7b4c65130bfff446d7f11` — byte-identical to the copy the mutation set was run on. Template: `rsa_sign_pss.c`. Structure:

- File-scope `msg[16]` — the `rsa_sign_pss` bytes reused (`"rsa_sign_pss msg"` as a hex array; ruled kept, spec row says so). No KAT (randomised nonce).
- Declarations: `bits`, `sp`, `pad`, `slen` gone; `gp[2]`; `char gname[32]`; `sig[72]` (P-256 DER maximum = 2 + 2 × (2 + 33)).
- SETUP: `params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0)`; `gp[0]` = `OSSL_SIGNATURE_PARAM_DIGEST` read-back.
- MAKE: `new_from_name("EC")`, `keygen_init`, `set_params`, `keygen`; key assert per §1 (four conditions in one `if`, the `strcmp`s last so they run on a filled buffer); MD fetch and assert as before; `mctx`.
- OPERATE: `EVP_DigestSignInit_ex(…, pkey, NULL)`; `get_params(pctx, gp)`; assert `dig == EVP_MD_get0_name(md)`; size query asserted **`siglen != sizeof(sig)`** (`!=`, not `>`: the query is deterministic and pins the curve size class — P-384 would give 104); second call asserted `siglen > sizeof(sig) || sig[0] != 0x30 || (size_t)sig[1] + 2 != siglen`.
- VERIFY: as `rsa_sign_pss` with `NULL` params — positive `!= 1`, `memcpy`/flip/**re-init**/negative non-zero, `ERR_clear_error()` (hygiene here: the stack is empty after an ECDSA negative).
- REPORT: `ecdsa_sign PASS curve=P-256 variant=SHA-256`, both literals behind their asserts (`curve` behind the group-name compare, `variant` behind `is_a` and the `dig` read-back). `fail:` unchanged; `pctx` never freed.

**Build and run** (outputs under the ignored `test/ecdsa_sign/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a

$ sha256sum corpus/programs/ecdsa_sign.c
be2a7440892c5a211e76e5ecd75c88417edda449a0f7b4c65130bfff446d7f11  corpus/programs/ecdsa_sign.c

$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/ecdsa_sign/ecdsa_sign.map -o test/ecdsa_sign/ecdsa_sign corpus/programs/ecdsa_sign.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl

$ ./test/ecdsa_sign/ecdsa_sign; echo "exit=$?"
ecdsa_sign PASS curve=P-256 variant=SHA-256
exit=0

$ time test/ecdsa_sign/ecdsa_sign
ecdsa_sign PASS curve=P-256 variant=SHA-256

real    0m0.002s
user    0m0.002s
sys     0m0.000s

$ file test/ecdsa_sign/ecdsa_sign
test/ecdsa_sign/ecdsa_sign: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=d57a34fa903e49d8afc839dd4341c60c28403e3d, for GNU/Linux 3.2.0, not stripped

$ ldd test/ecdsa_sign/ecdsa_sign | grep -i crypto; echo "grep_exit=$?"
grep_exit=1

$ nm test/ecdsa_sign/ecdsa_sign | grep -c ' T EC_'
153
$ nm test/ecdsa_sign/ecdsa_sign | grep -c ' T SHA256_'
4
$ nm test/ecdsa_sign/ecdsa_sign | grep -c ' T ECDSA_'
14
```

Compiler silent under `-Wall` (confirmed by you). Both hashes match in full. `ldd` clean. **`SHA256_` 4** — the SHA-2 / `internal` row's evidence, the same count as `rsa_sign_pss`. **`EC_` 153 on 3.5.8 vs 162 on the sandbox's 3.0.13 static archive** (sbx, same link shape, same source): unlike `RSA_` 81, the classic `EC_` prefix is *not* a cross-version invariant — 153 is the 3.5.8 figure for the family and is not to be predicted from the sandbox. **`ECDSA_` is 14 on both** 3.5.8 (T) and 3.0.13 (sbx) — `ECDSA_sign`, `ECDSA_do_sign`, `ECDSA_verify`, `ECDSA_size`, the `ECDSA_SIG_*` accessors — so the family invariant is the `ECDSA_` prefix, not `EC_`: the classic ECDSA entry points are frozen since 3.0 while the wider `EC_` surface (`EC_KEY_*`, `EC_GROUP_*`) kept losing deprecated functions. Expect 14 again wherever ECDSA is linked (`composite_tls`); expect it absent from `ecdh_agree`. **0.002 s** — the first run in the series with no prime search: EC keygen is one fixed-cost scalar multiplication, so this is stable where the RSA figures (0.030–0.049 s) were noise; the floor for a public-key program with nothing randomised-length in it (§3.1 timing series).

**Draft errors caught before the run** (each confirmed by compiling in the sandbox, `-Wall`):

- *Draft 1* (4,519 bytes, sha256 `d8bf71ff…`): `unsigned chat gname[32]` — `chat` for `char` (hard; cascaded into four undeclared/expected-`)` errors and three unused-variable warnings); `EVP_PKEY_get_group_name(key, …)` — `key` for `pkey` (hard); the key-assert `if` missing its closing `)` (hard); `gname` declared `unsigned char` — `-Wpointer-sign` under `-Wall` once the above were fixed; **`gname` filled and never compared** — the `if` asserted only that the read-back succeeded, so `curve=P-256` had no assert behind it (logic); comment still read "randomised salt".
- *Draft 2* (4,420 bytes, `06016c20…`): clean at -O0 and -O2, runs and passes — with the compare **still missing**. Proven on the draft bytes: group changed to `secp256k1` → `ecdsa_sign PASS curve=P-256 variant=SHA-256`, exit 0. The vacuous-pass row this program was placed in the order to establish.
- *Draft 3* (4,473 bytes, `be2a7440…`): compare added as the fourth condition; clean at -O0 and -O2; five consecutive runs pass; `grep rsa` on the source clean (the message exists only as hex). Committed unchanged.

**Mutation check (sbx, -O2, on `be2a7440…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| group `"P-255"` | — | stack: `group_new_from_name:invalid curve` | 1 |
| group `"P-384"` | — | `ecdsa_sign: generated key is not EC / 256 bits / P-256` | 1 |
| **group `"secp256k1"`** | — | same | **1 — the name compare is the only check that rejects it** |
| secp256k1 + name compare bypassed | `PASS curve=P-256 …` | — | 0 (expected: shows the compare is load-bearing — the draft 2 state) |
| `set_params` call removed | — | `ecdsa_sign: failed with empty OpenSSL error stack` | 1 (the 23 Sept log §2 fallback, firing for real for the first time) |
| `new_from_name("RSA")` | — | `generated key is not EC…` | 1 |
| fetch `SHA2-384` | — | `fetched digest is not SHA-256 / 32 bytes` | 1 |
| `sig[72]` → `sig[71]` | — | `signature length buffer error` | 1 |
| `sig[72]` → `sig[80]` | — | same | 1 (`!=` is doing work: `>` would have passed this) |
| DER tag `0x30` → `0x31` | — | `signature length / DER shape error` | 1 |
| positive verify over `siglen − 1` | — | `failed with empty OpenSSL error stack` | 1 (verify returned −1 and pushed nothing) |
| same, with `!` instead of `!= 1` | `PASS …` | — | 0 (expected: `!(−1)` is false — proves `!= 1` is load-bearing, as in `rsa_sign_pss` draft 1) |
| flip removed | — | `negative verify unexpectedly succeeded` | 1 |
| re-init before the negative removed | `PASS …` | — | 0 (expected: spec §3.9) |
| `ERR_clear_error()` removed | `PASS …` | — | 0 (expected: hygiene) |
| `pctx` freed in `fail:` | — | valgrind: invalid read in `EVP_PKEY_CTX_free`, block already freed by `EVP_MD_CTX_free` | — |

Twelve fail rows on their own named checks; three explained passes; ownership hazard confirmed. Two sandbox notes: ASan hangs on this container whenever it has a report to write (it runs the clean binary fine), so the ownership row is valgrind this time; and the `siglen − 1` row lands in the *fallback* message, not the stack — an ECDSA DER-decode failure returns −1 with nothing pushed, so without the `reported`/empty-stack fallback that path would have exited 1 in silence.

**Commit:**

```
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/ecdsa_sign.c
$ git ls-files -s corpus/programs/ecdsa_sign.c
100644 afccd5b7c8c705af5c78f8a0d121b513f18d8f23 0       corpus/programs/ecdsa_sign.c
$ git commit -m "corpus: programs/ecdsa_sign.c"
[master 22ccbb0] corpus: programs/ecdsa_sign.c
 1 file changed, 116 insertions(+)
 create mode 100644 corpus/programs/ecdsa_sign.c
```

The two accepted `/home/` lines only. `100644` on the first source committed since `core.fileMode = false` — footnote 6(h) held on its first live test.

## 3. Spec (commit `4f3ddb1`)

To make, reviewed via `git diff --word-diff`:

- **Header status:** 10/15; `ecdsa_sign` (T) 24 Sept; five remaining.
- **`ecdsa_sign` row:** embedded input "fixed 16-byte message (`"rsa_sign_pss msg"`, typed as a hex array — the `rsa_sign_pss` bytes reused)"; operation column rewritten from §2's structure (group as `OSSL_PARAM`, the four-condition key assert with the two accepted names, `NULL` signature params, digest read-back assert, `!=` size query, DER shape check, exactly-1 positive, re-init, negative, `ERR_clear_error()` hygiene, `pctx` never freed); "normalise" note removed; "(T) 24 Sept, passed against `3.5.8-O2`; `curve` literal behind the group-name compare, `variant` literal behind `is_a` and the `digest` read-back".
- **§3.7:** the [rec] paragraph replaced by the ruling in §1 with the probe result and the (T) confirmation; `is_a` cannot see the curve (`"P-256"` → 0, sbx and T); the secp256k1 finding — bits and size do not identify the curve, the name compare is the only evidence (the OAEP situation, §3.8).
- **§3.8:** one sentence — the ECDSA signature context exposes `algorithm-id`, `digest-size`, `digest` only; `pad-mode`/`saltlen` are RSA's.
- **§3.9:** one sentence — holds for ECDSA (stale context → 0 for the good message, sbx); an ECDSA negative leaves the stack empty, so `ERR_clear_error()` is hygiene there, required for PSS.
- **New §3.11** — ECDSA signature length: DER, 70–72 bytes typical, shorter possible; the size query is the fixed maximum (72 for P-256, = `EVP_PKEY_get_size`), asserted `!=`; the actual length is checked by DER shape, never by a fixed value.
- **§4 item 3:** `ecdsa_sign` (T) 24 Sept; §3.7 ruled.

## 4. Timetable (commit `ab60368`)

- Header: new "**updated Thursday 24 September 2026, second edit**" entry under `287630b`: `ecdsa_sign` committed (T), sources 10/15; spec §3.7 ruled on the sandbox probe and confirmed on the frozen build; spec §3.11.
- Program-sources box: **10/15**; `ecdsa_sign.c` 24 Sept (`22ccbb0`; `287630b` §2, pasted output).
- Footnote 6(h): "held on its first live test, `22ccbb0`" — optional.

## 5. Corrections (this log)

- **23 Sept log resume line and §§9, 11** ("`287630b`"): `287630b` there is **`3d43d0e`**, commit message `docs: 23 Sept progress log`. Its §9 item 6 push is done — `origin/master` was at `3d43d0e` at the start of this chat; time not recorded.
- **Claude, this chat — first §3.7 probe:** printed `siglen = 0` for the ECDSA size query and briefly reported that the template's first-call buffer check would be vacuous. The probe put `n` in the same `printf` argument list as the `EVP_DigestSign` call that sets it; argument evaluation order is unspecified and GCC read `n` first. Isolated, the query returns 72 every time. Caught within the same sitting, before the walkthrough; no document carried the wrong value.
- **Claude, this chat — `EC_` count:** the sandbox's 162 was not predicted to transfer, and it did not (153 on 3.5.8). Recorded as a per-version figure, not an error; the 23 Sept log §8's `RSA_` correction already warned against predicting counts from the sandbox.
- **`ecdsa_sign.c` drafts 1–2 (this chat):** errors listed in §2, all fixed before the run; `22ccbb0` is the version that ran.

## 6. Timing series for the §3.1 ruling

All `3.5.8-O2`, program -O2, asm, WSL2 Kali: RSA-2048 keygen 0.049 s / 0.030 s; RSA-3072 keygen + OAEP 0.236 s; **EC P-256 keygen + sign + two verifies 0.002 s**. The EC figure is the floor for a public-key program with no prime search in it; it is what `ecdh_agree` and `composite_tls` will sit near, and what makes `dhparam_gen`'s tens-of-seconds stand out when it arrives.

## 7. Next

1. **Window 3: program sources — `ecdh_agree`** next (spec §4 item 3). Template `ecdsa_sign.c`: the EC keygen block twice (two keys, two contexts or one reused); no MD, no `EVP_MD_CTX`; `EVP_PKEY_derive_init_ex` / `EVP_PKEY_derive_set_peer` / two-call `EVP_PKEY_derive` in each direction, both 32 bytes, `memcmp`; the vacuous-pass row to plan is a derive against the *same* key on both sides (A→A vs A→A trivially agree). Sbx probe first: what the derive context's gettables are, and the size query value.
2. **[rec] `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`** (22 Sept log Addendum 1 §6 item 2) — still open.
3. **Spec rulings before their programs:** §3.1 (`dhparam_gen`), §3.2 (`composite_tls`), §3.3 (`negative_nocrypto`). §3.7 closed (§1).
4. `step4b/scan_sigs.py` shebang check (23 Sept log §5). Items 4–6 of the 21 Sept log §7 unchanged.
5. **Push** `22ccbb0`, `4f3ddb1`, `ab60368`, `287630b` to `origin/master`. Footnote 6(a) sync of this log, the timetable, the spec and `ecdsa_sign.c` to the Windows side: *done 19:02 local*.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/ecdsa_sign.c` | `22ccbb0`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/` other nine sources | unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `4f3ddb1` |
| `corpus/programs/` (other 5 sources) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `ab60368` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-24.md` | this file, `287630b` |
| `test/ecdsa_sign/` | `ecdsa_sign` + `.map`, `gname_probe.c` + binary; ignored, not committed |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked, §2) |
| `.git/config` | `core.fileMode = false` (unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 9. Commit list for this hand-off

- `22ccbb0` — `corpus: programs/ecdsa_sign.c`
- `4f3ddb1` — `corpus: programs/CS6727_Program_Sources_Spec.md`
- `ab60368` — `docs: CS6727_Timetable.md`
- `287630b` — `docs: 24 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.

## Addendum 1 — 24 Sept, ~19:30–19:45 local: timetable trimmed; closed-window appendix; footnote 6(i) [rec → accepted]

Same chat, after the push of `287630b` (§7 item 5). Prompted by the observation that the timetable and spec are uploaded at the start of every chat and the timetable was growing with every session. Measured (sbx, on the `ab60368` text): timetable 30,988 bytes — header change-log paragraph 4,381 bytes and 17 "updated …" entries, one added per session; Windows 0–2 (all closed) 6,071 bytes; the program-sources box 1,089 bytes (Claude first reported it as 5.6 KB — the measurement had swept in the header line; corrected in the same sitting, §Corrections). Spec 26,617 bytes, of which the header is 801 — the spec's size is its §2 table and §3 rulings, which stop growing at 15/15; not touched.

**Ruling:** three moves, nothing deleted, one commit — `docs: timetable — change log and closed windows to appendix; footnote 6(i)`:

1. **Header change log retired.** The 17-entry paragraph is replaced by one sentence pointing at `git log --follow docs/CS6727_Timetable.md`; every entry already cited the log holding its evidence. The paragraph is preserved verbatim as `docs/CS6727_Timetable_Closed.md` §A.
2. **Windows 0–2 moved out.** Full text (criteria, ticks, evidence notes) is now `docs/CS6727_Timetable_Closed.md` §B; the timetable keeps a three-line summary under "Windows 0–2 — closed". **The two Window 2 boxes still open — the QED cryptolib description JSON and the ML-QED-Lite skim, both annotated "carried into Window 3" but never listed there — are re-listed in Window 3 as boxes marked *(carried from Window 2)*.** Open-box count 57 before and after.
3. **Program-sources box shortened** to the count, the spec citation and a pointer: per-program dates, commits and pasted output are in the spec header and the per-day logs; the list as it stood is `docs/CS6727_Timetable_Closed.md` §C.

**New footnote 6(i):** no change log and no closed windows in the timetable; a closing window moves to the appendix in the same commit as the log that closes it, any open box in it re-listed first; appendix text is never edited after arrival (corrections go in a log); the appendix is not uploaded to chats.

Result: timetable 30,988 → 22,178 bytes, 162 → 130 lines, and its size no longer tracks session count. The appendix is 12,350 bytes and stays out of chats. Strict `/home/` grep clean on both files.

**Supersession record (timetable rule, "retired only by a correction entry in a log naming the superseding record"):** the header paragraph, the Window 0–2 sections and the sources box's per-program list as of `ab60368` are superseded by `docs/CS6727_Timetable_Closed.md` §§A–C at `48023da`.

**Correction (this addendum):** Claude's size analysis in the chat gave the sources box as "5.6 KB, growing a clause per program"; it is 1,089 bytes. Item 3 was kept because it is still the one box that grows per program and the record it drops is duplicated in two uploaded files; on the corrected number its saving is ~0.8 KB, and it can be reverted from §C without loss if the per-program list is wanted back in the box.

**Files:** `docs/CS6727_Timetable.md` (`48023da`), `docs/CS6727_Timetable_Closed.md` (new, `48023da`), this addendum (`<L2>`). Resume line unchanged; the next chat uploads the timetable at `48023da`, never the appendix.
