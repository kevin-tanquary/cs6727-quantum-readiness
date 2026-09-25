# CS 6727 Progress Log — 24 September 2026, second sitting (`ecdh_agree` and `dh_agree` pass (T); sources 12/15; DH-prime box closed)

Covers the chat of Thu 24 Sept 20:10 – ~23:15 local, continuing from the 24 Sept log's resume line ("Continue Window 3: program sources — `ecdh_agree`"). Two measurements — `ecdh_agree` and `dh_agree` built and run against the frozen `3.5.8-O2` tree (T) — and one Window 3 box closed on (T) evidence (the ffdhe2048 prime as static data). No library builds, no apt activity. You wrote both sources by hand; Claude ran the sandbox probes first, walked the differences from the template, reviewed the drafts, and compiled and mutation-tested each in the sandbox. Two spec edits and the timetable edit this sitting were drafted by Claude from the chat and committed by you after review via `git diff --word-diff` — a change in provenance for those files, recorded per commit below. Sandbox checks are GCC 13.3 / OpenSSL 3.0.13 as in every previous log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`2e307e4`), `corpus/generator.toml` (`5a81c82`, unchanged), `corpus/programs/CS6727_Program_Sources_Spec.md` (`2fe5b70`) and `corpus/programs/dh_agree.c` (`6cef52b` — the DH keygen block is the starting point for `dhparam_gen`, whose paramgen replaces the named group). Then state **"Continue Window 3: program sources — `dhparam_gen`"** (§7 item 1) — **spec §3.1 must be ruled first**, and the natural opening is a sandbox timing of both options. The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`<L>`** (this log) on top of `2e307e4` (timetable), `2fe5b70` (spec), `6cef52b` (`dh_agree.c`), `75a605c` (spec), `c309619` (`ecdh_agree.c`) and `48023da` (24 Sept log Addendum 1). `origin/master` is at `48023da` until the push (§7 item 5).

---

## 1. `ecdh_agree` (T) — eleventh program source

**Sandbox probes** (sbx, OpenSSL 3.0.13), run before the walkthrough (the 24 Sept log §7 item 1 plan: derive-context gettables, size query, same-key case):

| Question | Result |
|---|---|
| Derive-context gettables (after `EVP_PKEY_derive_init_ex`) | `ecdh-cofactor-mode kdf-type kdf-digest kdf-outlen kdf-ukm`; no `digest`. Defaults: `kdf-type` = `""`, `ecdh-cofactor-mode` = 0. Nothing is set, so nothing is read back (spec §3.8) |
| Size query `EVP_PKEY_derive(ctx, NULL, &len)` | 32, deterministic, = field size (P-384 → 48; **secp256k1 → 32**). Fails before `set_peer` (`ecdh_plain_derive:missing key`) |
| A→B vs B→A | 32 bytes each, `memcmp` 0; A→B twice identical |
| Same key both sides (A→A) | returns 1, 32 bytes, differs from A→B — the vacuous-pass row; needs a program-own guard |
| Wrong-curve peer (P-384; secp256k1) | `set_peer` → 0, `ecdh_match_params:mismatching domain parameters` |
| RSA key as peer | `set_peer` → **−2**, `operation not supported for this keytype` — `set_peer` is tested `!= 1` |
| **Buffer smaller than 32** | `EVP_PKEY_derive` returns **1**, `outlen` = buffer size, empty stack — silent truncation. The size-query assert is the only guard |
| Second derive / re-peer on the same context | both work — **spec §3.9 does not apply to derive contexts** |
| One `kctx`, keygen twice, no re-init | both 1, distinct keys, both `prime256v1` |
| `EVP_PKEY_eq` | `(a, b)` 0; `(a, a)` 1 |
| Stack after a successful run | empty — no `ERR_clear_error()` in this program |

**Rulings [rec → accepted]:** one `kctx`, two keygens; negative derive in (re-peer `dctx_a` to `pkey_a`, secret must differ — the agree-role analogue of the flipped-message verify, and the only in-program check that rejects same-key-both-sides); no read-back on the derive context (nothing was set).

**Source:** `corpus/programs/ecdh_agree.c`, `c309619`, 5,248 bytes, 133 lines, sha256 `89c6182ac92faa0fe96dcca44a7838f92d4f52ccdb264880b3b3a163f1ab9d3c` — byte-identical to the mutation-set copy (git blob `be1530ac…` reproduced in the sandbox). Template `ecdsa_sign.c`. Structure: no embedded input; seven headers; declarations `kctx`, `pkey_a`/`pkey_b`, `dctx_a`/`dctx_b` (program-owned), `sec_ab`/`sec_ba`/`sec_aa[32]` with `len_*`, `gname[32]`, `reported`. MAKE: `new_from_name("EC")`, `keygen_init`, `set_params`, keygen ×2; the four-condition key assert on each key; `EVP_PKEY_eq(pkey_a, pkey_b) != 0` → "key pairs are identical". OPERATE ×2: `new_from_pkey`, `derive_init_ex(NULL)`, `set_peer` `!= 1`, size query asserted `!= sizeof`, buffer call, length asserted `!= sizeof`. VERIFY: `memcmp(sec_ab, sec_ba)`; re-peer `dctx_a` to `pkey_a`, same two-call derive into `sec_aa`, `memcmp(sec_aa, sec_ab) == 0` → "derive ignores the peer". REPORT `ecdh_agree PASS curve=P-256`, the literal behind both group-name compares. `fail:` frees both derive contexts (ownership is the program's — the reverse of `ecdsa_sign`'s `pctx`).

**Build and run** (T, outputs under the ignored `test/ecdh_agree/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a
$ sha256sum corpus/programs/ecdh_agree.c
89c6182ac92faa0fe96dcca44a7838f92d4f52ccdb264880b3b3a163f1ab9d3c  corpus/programs/ecdh_agree.c
$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/ecdh_agree/ecdh_agree.map -o test/ecdh_agree/ecdh_agree corpus/programs/ecdh_agree.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
$ ./test/ecdh_agree/ecdh_agree; echo "exit=$?"
ecdh_agree PASS curve=P-256
exit=0
$ time test/ecdh_agree/ecdh_agree
ecdh_agree PASS curve=P-256

real    0m0.002s
user    0m0.002s
sys     0m0.000s
$ file test/ecdh_agree/ecdh_agree
test/ecdh_agree/ecdh_agree: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=39b033b0c50ed415ff67cd03260ebe6422be6f5d, for GNU/Linux 3.2.0, not stripped
$ ldd test/ecdh_agree/ecdh_agree | grep -i crypto; echo "grep_exit=$?"
grep_exit=1
$ nm test/ecdh_agree/ecdh_agree | grep -c ' T ECDH_'
2
$ nm test/ecdh_agree/ecdh_agree | grep -c ' T ECDSA_'
14
$ nm test/ecdh_agree/ecdh_agree | grep -c ' T EC_'
153
$ nm test/ecdh_agree/ecdh_agree | grep -c ' T SHA256_'
4
```

Compiler silent under `-Wall` (confirmed by you). Both hashes match in full. `ldd` clean. **0.002 s**, the `ecdsa_sign` floor. **Counts `ECDH_` 2, `ECDSA_` 14, `EC_` 153, `SHA256_` 4 — all four identical to `ecdsa_sign` on the same archive** (and to each other's sandbox pairs: 2 / 14 / 162 / 4). The static link pulls the default provider's whole dispatch table, so `nm` prefix counts measure the library build, not the program: they are evidence a family is *linked*, never that it is *reachable* (tables doc §2.2); the per-program truth is the linker-map / `linked_not_reachable` work. `ECDH_` 2 (`ECDH_compute_key`, `ECDH_KDF_X9_62`) is the family's cross-version invariant on first measurement; expect it in every static binary.

**Draft errors caught before the run** (sbx, `-Wall`):

- *Draft 1* (4,826 B, `bfd3ab6c…`): `EVP_MD_CTX_free(dctx_a)` / `(dctx_b)` — the template's line 110 with the variable renamed; two `-Wincompatible-pointer-types` warnings, **segfault** at -O0 and -O2 after the PASS line (valgrind: `EVP_MD_CTX_reset` jumps to `0x8948550000017384`, "not stack'd, malloc'd or free'd"); with stdout to a pipe the PASS line is lost in the unflushed buffer, so the generator would have seen a silent crash. Negative derive borrowed `&len_ba` as its in/out length and had no length assert.
- *Draft 2* (5,245 B, `6a333208…`): clean, passes, valgrind clean — but the negative's buffer call still passed `&len_ba`, so its length assert on `len_aa` re-read the size-query value and never saw what the derive wrote (logic). A's/B's messages named, the negative's not.
- *Draft 3* (5,247 B, `e3a2bb95…`): `&len_aa`, messages named; clean, five passes, valgrind clean; full mutation set run.
- *Committed* (5,248 B, `89c6182a…`): `if(` → `if (` on line 48; mutation set re-run on these bytes, same result.

**Mutation check (sbx, -O2, on `89c6182a…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| `set_params` removed | — | `failed with empty OpenSSL error stack` | 1 |
| group `"P-255"` | — | stack: `group_new_from_name:invalid curve` | 1 |
| group `"P-384"` | — | `generated key A is not EC / 256 bits / P-256` | 1 |
| **group `"secp256k1"`** | — | same | **1 — the name compare is the only check that rejects it** |
| secp256k1 + compare bypassed | `PASS curve=P-256` | — | 0 (expected) |
| `new_from_name("RSA")` | — | `generated key A is not EC…` | 1 |
| `sec_ab[64]` | — | `shared secret buffer A error` | 1 |
| `sec_ab[16]` | — | same | 1 |
| **`sec_ab[16]`, size query removed, in-length `sizeof`** | `PASS …` | — | **0 (expected: silent truncation, both sides agree on 16 bytes — the size query is load-bearing)** |
| second keygen → `pkey_b = pkey_a` | — | `generated key pairs are identical` | 1 |
| every peer `pkey_a` (same key both sides) | — | `derive ignores the peer` | 1 |
| both contexts from `pkey_b`, both peers `pkey_a` | — | same | 1 |
| re-peer removed | — | same | 1 (the re-peer is load-bearing) |
| `eq` guard removed **and** `pkey_b = pkey_a` | — | same | 1 (second layer) |
| `derive_init_ex` removed | — | stack: `EVP_PKEY_derive_set_peer_ex:operation not supported for this keytype` | 1 — `set_peer` returned −2 |
| same, with `!` on `set_peer` | — | `shared secret buffer A error` **and** two stack entries | 1 (expected: −2 passes `!`; misattributed, two things on stderr — proves `!= 1` on `set_peer` load-bearing; run on `e3a2bb95…`, independent of line 48) |
| `set_peer` removed | — | stack: `ecdh_plain_derive:missing key` | 1 |
| positive `memcmp` removed | `PASS …` | — | 0 (expected) |
| negative `memcmp` removed | `PASS …` | — | 0 (expected) |
| `dctx_a`/`dctx_b` not freed | `PASS …` | — | 0; valgrind: two blocks definitely lost (176 direct each) |

Fifteen fail rows on their own named checks, four explained passes, one leak row.

**Commit:**

```
$ git status --short
?? corpus/programs/ecdh_agree.c
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/ecdh_agree.c
$ git ls-files -s corpus/programs/ecdh_agree.c
100644 be1530ac209b57140945b63827141a0ebef5688f 0       corpus/programs/ecdh_agree.c
$ git commit -m "corpus: programs/ecdh_agree.c"
[master c309619] corpus: programs/ecdh_agree.c
 1 file changed, 133 insertions(+)
 create mode 100644 corpus/programs/ecdh_agree.c
```

The two accepted `/home/` lines only; `100644`.

## 2. `dh_agree` (T) — twelfth program source

**Sandbox probes** (sbx, OpenSSL 3.0.13), run before the walkthrough (spec §3.12 required it):

| Question | Result |
|---|---|
| `EVP_PKEY_get_group_name` on a `"ffdhe2048"` key | **`ffdhe2048`** — the config string; `group` is a true read-back, the first since `modulus_bits` |
| Key read-backs | `is_a("DH")` 1, `"DHX"` 0; bits 2048; size 256; `eq` (a,b) 0, (a,a) 1; one `kctx`, keygen twice works |
| Derive-context params | gettables `kdf-type kdf-digest kdf-outlen kdf-ukm cekalg`; settables add **`pad`** — settable, not gettable (`get_params` returns 1 and leaves the value untouched) |
| Size query | 256; fails before `set_peer` (`missing key`) — same order as ECDH |
| **Secret length, `pad` unset** | 256 on 597/600 fresh pairs, **255 on 3**; over 3,000: 13 short. Leading zero bytes are stripped (`DH_compute_key` semantics) |
| Secret length, `pad = 1` at `derive_init_ex(ctx, params)` | **256 on 3,000/3,000** |
| Buffer smaller than 256 | **returns 0, `dh_plain_derive:output buffer too small`**, with or without `pad` — DH does not truncate silently; ECDH did |
| Wrong-group peer (`ffdhe3072`; `modp_2048`) | `set_peer` 0, `dh_match_params:mismatching domain parameters` |
| EC key as peer | `set_peer` −2 |
| Misspelt group `"ffdhe2047"` | loud at `set_params`: `dh_gen_common_set_params:passed invalid argument` (EC rejected at keygen) |
| No group | keygen 0, empty stack — fallback path |
| Program shape timing | 0.006–0.011 s (sbx) |

**Window 3 box (DH prime as static data), sbx preview:** the ffdhe2048 prime is in the binary in OpenSSL's storage form (`bn_dh.c`: 64-bit words, least significant first, each little-endian). `strings` cannot see it; a big-endian byte search finds nothing; the RFC 7919 groups share their top words, so the search anchors on the low words. *p* was extracted from the library itself (`EVP_PKEY_get_bn_param(…, OSSL_PKEY_PARAM_FFC_P)`), not typed. Present once in every static binary on the sandbox archive — including `ecdsa_sign` and `ecdh_agree` — and ffdhe3072 likewise. Confirmed (T) below.

**Rulings [rec → accepted]:** `ecdh_agree.c` as template; `pad = 1` via `OSSL_PARAM` at both `derive_init_ex` calls (not a separate `set_params`); `group` printed as the read-back (`%s` of `gname`, behind the compare), not as a literal.

**Source:** `corpus/programs/dh_agree.c`, `6cef52b`, 5,398 bytes, 138 lines, sha256 `2ae3dcf512907acde764d4b0c93fa647628538dbd284c662696a3d653534f3b5` — byte-identical to the mutation-set copy (blob `763198ab…` reproduced in the sandbox). Structural diff from `ecdh_agree.c`: `"DH"`, `"ffdhe2048"`, 2048/256, single-spelling name compare, `dparams` (`OSSL_EXCHANGE_PARAM_PAD`, `construct_uint`, `pad = 1`) passed at both `derive_init_ex`, and the PASS line printing `gname`. Everything else — `eq` guard, `set_peer` `!= 1`, size/length asserts, `memcmp`, negative re-peer, `fail:` — is the template's. No `<openssl/dh.h>`.

**Build and run** (T, outputs under the ignored `test/dh_agree/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a
$ sha256sum corpus/programs/dh_agree.c
2ae3dcf512907acde764d4b0c93fa647628538dbd284c662696a3d653534f3b5  corpus/programs/dh_agree.c
$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/dh_agree/dh_agree.map -o test/dh_agree/dh_agree corpus/programs/dh_agree.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
$ ./test/dh_agree/dh_agree; echo "exit=$?"
dh_agree PASS group=ffdhe2048
exit=0
$ time test/dh_agree/dh_agree
dh_agree PASS group=ffdhe2048

real    0m0.004s
user    0m0.000s
sys     0m0.000s
$ file test/dh_agree/dh_agree
test/dh_agree/dh_agree: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=435a97c27a664ccec881231cf8be13f4e4081488, for GNU/Linux 3.2.0, not stripped
$ ldd test/dh_agree/dh_agree | grep -i crypto; echo "grep_exit=$?"
grep_exit=1
$ for p in DH_ ECDH_ ECDSA_ EC_ SHA256_; do printf "%-8s %s\n" "$p" "$(nm test/dh_agree/dh_agree | grep -c " T $p")"; done
DH_      41
ECDH_    2
ECDSA_   14
EC_      153
SHA256_  4
```

Compiler silent under `-Wall` (confirmed by you). Both hashes match in full. `ldd` clean. **0.004 s** on the 3.5.8 asm build (sbx 0.011 s) — 2048-bit modexp in Montgomery asm; the EC-class floor, nowhere near `dhparam_gen`'s expected range. **`DH_` 41** is the family's first measurement; every other count identical to `ecdh_agree`'s.

**Window 3 box closed (T):**

```
$ for b in test/dh_agree/dh_agree test/ecdsa_sign/ecdsa_sign; do printf "%-32s " "$b"; od -An -v -tx1 "$b" | tr -d ' \n' | grep -o 'ffffffffffffffff975c286138426b88faefb2c1264af3c6' | wc -l; done
test/dh_agree/dh_agree           1
test/ecdsa_sign/ecdsa_sign       1
$ strings test/dh_agree/dh_agree | grep -c ffdhe2048
5
```

The hex string is the prime's low three 64-bit words in storage form (`FFFFFFFFFFFFFFFF`, `886B423861285C97`, `C6F34A26C1B2EFFA`, each written little-endian, least significant first). One copy in `dh_agree`, one in `ecdsa_sign` (a binary that never touches DH); the five `strings` hits are the group *name* in OpenSSL's name table, not the prime. So: the constant exists, in LE-word form, and is library-wide; the "no fixed DH constants" assumption is refuted; the signature-file entry is the low-words hex with the linked-not-reachable caveat (spec §3.13; timetable box ticked). A constant-scanner that reports DH on a static `aes128_cbc` row is reporting the library — a Table 3a prediction now written down before the sweep.

**Draft errors caught before the run** (sbx, `-Wall`):

- *Draft 1* (5,198 B, `f94d20ad…`): clean, passes, valgrind clean — but the **`EVP_PKEY_eq` guard was missing** (the structural diff against the template showed the block absent; logic) and the `fail:` fallback string still read `ecdh_agree:` (template leftover in an output string). Comments used the EC `x(a.B)` notation; the single `strcmp` kept the two-alias parentheses.
- *Draft 2* (5,400 B, `b78eaaae…`): guard restored — with **`ecdh_agree:` in its message** (`grep -n ecdh` found exactly that line); everything else fixed.
- *Draft 3* = committed (5,398 B, `2ae3dcf5…`): `grep ecdh` 0; clean; five passes; 3,000 consecutive runs, 0 failures; full mutation set.

**Mutation check (sbx, -O2, on `2ae3dcf5…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| `set_params` removed | — | `failed with empty OpenSSL error stack` | 1 |
| group `"ffdhe2047"` | — | stack: `dh_gen_common_set_params:passed invalid argument` | 1 |
| group `"ffdhe3072"` | — | `generated key A is not DH / 2048 bits / ffdhe2048` | 1 |
| **group `"modp_2048"`** | — | same | **1 — name compare only** (same bits, same 256-byte secret) |
| modp_2048 + compare bypassed | **`PASS group=modp_2048`** | — | 0 (expected for the program; the read-back print exposes the wrong group on stdout, so the generator's PASS-line comparison fails it — a literal would have passed) |
| `new_from_name("EC")` | — | stack: `group_new_from_name:invalid curve` | 1 |
| `sec_ab[512]` / `[128]` | — | `shared secret buffer A error` | 1 / 1 |
| **`sec_ab[128]`, size query removed** | — | stack: `dh_plain_derive:output buffer too small` | **1 — no silent truncation (ECDH's twin row passed)** |
| second keygen → `pkey_b = pkey_a` | — | `generated key pairs are identical` | 1 |
| every peer `pkey_a` / both contexts swapped / re-peer removed / `eq` bypassed + same key | — | `derive ignores the peer` | 1 ×4 |
| `derive_init_ex` removed | — | stack: `…set_peer_ex:operation not supported for this keytype` | 1 (−2) |
| same, `!` on `set_peer` | — | `shared secret buffer A error` + two stack entries | 1 (expected: misattributed) |
| `set_peer` removed | — | stack: `dh_plain_derive:missing key` | 1 |
| **`pad` key as the string `"padd"`** | `PASS …` | — | 0 (expected: `set_params` ignores unknown keys, spec §3.10 — the macro is the guard) |
| **`pad` removed, × 3,000** | — | `shared secret length A error` ×7, `negative derive length error` ×15 | **22 of 3,000** (expected ≈ 23: two independent secrets per run at p ≈ 1/256; B's check never fires — A's catches the shared secret first) |
| committed bytes, × 3,000 | `PASS …` | — | **0 of 3,000** |
| positive / negative `memcmp` removed | `PASS …` | — | 0 / 0 (expected) |
| `dctx_a`/`dctx_b` not freed | `PASS …` | — | 0; valgrind: two blocks definitely lost |

Seventeen fail rows on their own named checks, five explained passes, one leak row, and the statistical pair (the standing evidence for `pad`, which cannot be read back — spec §3.13).

**Commit:**

```
$ git status --short
?? corpus/programs/dh_agree.c
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/dh_agree.c
$ git ls-files -s corpus/programs/dh_agree.c
100644 763198abfac999ce61ac4c50fbfa92f76114025b 0       corpus/programs/dh_agree.c
$ git commit -m "corpus: programs/dh_agree.c"
[master 6cef52b] corpus: programs/dh_agree.c
 1 file changed, 138 insertions(+)
 create mode 100644 corpus/programs/dh_agree.c
```

The two accepted `/home/` lines only; `100644`.

## 3. Spec (commits `75a605c`, `2fe5b70`)

Both edits drafted by Claude from the chat on a copy of the committed text, reviewed by you via `git diff --word-diff`, committed unchanged (the second edit was made on the `75a605c` text as uploaded, confirmed byte-identical to the first edit as sent). First time the spec has carried Claude-drafted text; every (T) marker in it rests on output pasted in this chat, everything else is (sbx).

- **`75a605c`** (after `ecdh_agree`, 11 insertions / 6 deletions): header 11/15; §1 item 4 — agree programs perform one negative derive; `ecdh_agree` row rewritten from the committed file; §3.7 "once per generated key"; §3.8 — ECDH derive-context gettables, nothing set so nothing read back; §3.9 — derive contexts are not consumed, `set_peer` returns −2 for a wrong key type or a skipped init; **new §3.12** — fixed-length secrets asserted `!=`, size query fails before `set_peer`, a short buffer truncates silently (the size-query assert is the only guard); §4 item 3.
- **`2fe5b70`** (after `dh_agree`, 9 / 4): header 12/15; `dh_agree` row; **§3.12 corrected** — DH returns 0 with `output buffer too small`, no silent truncation, fixed length only with `pad`; **new §3.13** — `pad` (leading-zero stripping, 597/600 and 13/3,000 short without it, 3,000/3,000 with it, settable-not-gettable, the §3.10 rules plus the 0/3,000 vs 22/3,000 statistical record; `group` read-back) and the prime as library-wide static data (LE-word form, low-words anchor, `strings` sees only the name, found in `dh_agree` and `ecdsa_sign`, same conclusion as the counts, Table 3a caveat); §4 item 3.

## 4. Timetable (commit `2e307e4`)

Drafted by Claude, reviewed and committed by you; first committed as `578e7ba` with the message `docs: programs/CS6727_Timetable.md` (the `programs/` copied from the spec's message) and amended unpushed to `2e307e4` with the standard `docs: CS6727_Timetable.md`. Open boxes 57 → 56.

- Program-sources box: **12/15**; spec `2fe5b70`.
- **DH probe binary box ticked** — 24 Sept (T): 1 hit in `dh_agree`, 1 in `ecdsa_sign`, `strings` 5 = the name; constant exists, LE-word form, library-wide; "no fixed DH constants" refuted; entry goes in the signature file with the caveat.
- Signature-data-file box (open): DH entry specified — low words, storage form, never big-endian, with the caveat (spec §3.13).

## 5. Corrections

- **24 Sept log §2, Claude's prediction "expect `ECDSA_` absent from `ecdh_agree`":** wrong — 14 on 3.5.8 (T) and sbx, and 14 again in `dh_agree`. The static link pulls the default provider's whole dispatch table; prefix counts measure the library build, not the program. The `SHA256_` 4 rows recorded for `rsa_sign_pss` and `ecdsa_sign` as "the SHA-2 / `internal` row's evidence" are evidence SHA-256 is *linked*, which holds for every program in the corpus; the `internal` truth rows rest on the programs' calls, not the count.
- **Line counts:** the 24 Sept log's "116 lines" for `ecdsa_sign.c` is git's count; `wc -l` gives 115 because the last line has no trailing newline. Same for both files this sitting (132/133, 137/138). Convention from here: git's count.
- **Spec §3.12 as committed in `75a605c`** said "the same shape is expected for `dh_agree`" — half wrong (fixed length yes, silent truncation no); corrected in `2fe5b70` the same evening.
- **Claude, this chat — mutation harness:** after the `ecdh_agree` line-48 edit, the `eq`-guard-bypass row's pattern still matched the old `if(` and silently ran as the plain same-key row; caught by reading the output (it fired the `eq` message instead of the negative's), pattern fixed, set re-run. No document carried the wrong row.
- **Timetable commit message** `578e7ba` → amended to `2e307e4` (§4).

## 6. Timing series for the §3.1 ruling

All `3.5.8-O2`, program -O2, asm, WSL2 Kali: RSA-2048 keygen 0.049 s / 0.030 s; RSA-3072 keygen + OAEP 0.236 s; EC P-256 keygen + sign + two verifies 0.002 s; **EC P-256 two keygens + three derives 0.002 s; DH ffdhe2048 two keygens + three derives 0.004 s**. Named-group DH is one modexp per keygen and per derive — the floor for the DH family. `dhparam_gen`'s safe-prime search is the outlier the §3.1 ruling is about; a sandbox timing of both §3.1 options is the first step of the next chat.

## 7. Next

1. **Window 3: program sources — `dhparam_gen`** next (spec §4 item 3). **§3.1 ruling first:** default safe-prime paramgen with a generator timeout, or `DH_PARAMGEN_TYPE_FIPS_186_4`. Sbx probe: time both at `pbits = 2048` (several runs — the safe-prime search is randomised), paramgen-object read-backs (`prime_bits` from the parameter `EVP_PKEY`), keygen from the parameters, `pairwise_check` on a context from the key, what the `OSSL_PKEY_PARAM_FFC_*` gettables offer, and whether the generated *p* is in the binary (it cannot be — it is runtime data — which is the DH-family contrast with `dh_agree`'s static prime). Starting point `dh_agree.c`'s keygen block with `EVP_PKEY_paramgen_init` / `paramgen` in front of it.
2. **[rec] `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`** (22 Sept log Addendum 1 §6 item 2) — still open.
3. **Spec rulings before their programs:** §3.1 (`dhparam_gen`), §3.2 (`composite_tls`), §3.3 (`negative_nocrypto`).
4. `step4b/scan_sigs.py` shebang check (23 Sept log §5). Items 4–6 of the 21 Sept log §7 unchanged.
5. **Push** `c309619`, `75a605c`, `6cef52b`, `2fe5b70`, `2e307e4`, `<L>` to `origin/master`. Footnote 6(a) sync of this log, the timetable, the spec, `ecdh_agree.c` and `dh_agree.c` to the Windows side.
6. When `composite_tls` is written: `grep -n ecdh` / `grep -n <template name>` on every draft before compiling — three template-name leftovers in output strings this sitting (`ecdh_agree` draft 1 comment class; `dh_agree` drafts 1 and 2, both in `fprintf` strings).

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/ecdh_agree.c` | `c309619`; passes against `3.5.8-O2` (T, §1) |
| `corpus/programs/dh_agree.c` | `6cef52b`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/` other ten sources | unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `2fe5b70` |
| `corpus/programs/` (`dhparam_gen`, `composite_tls`, `negative_nocrypto`) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `2e307e4` |
| `docs/CS6727_Timetable_Closed.md` | `48023da`; unchanged; not uploaded to chats |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-24.md` | `48023da` (Addendum 1); unchanged |
| `docs/CS6727_Progress_Log_2026-09-24b.md` | this file, `<L>` |
| `test/ecdh_agree/`, `test/dh_agree/` | binaries + `.map`; ignored, not committed |
| `test/ecdsa_sign/` | unchanged; its binary reused for the prime check (§2) |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked twice, §§1–2) |
| `.git/config` | `core.fileMode = false` (unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 9. Commit list for this hand-off

- `c309619` — `corpus: programs/ecdh_agree.c`
- `75a605c` — `corpus: programs/CS6727_Program_Sources_Spec.md` (11/15)
- `6cef52b` — `corpus: programs/dh_agree.c`
- `2fe5b70` — `corpus: programs/CS6727_Program_Sources_Spec.md` (12/15)
- `2e307e4` — `docs: CS6727_Timetable.md` (amended from `578e7ba`, unpushed)
- `<L>` — `docs: 24 Sept progress log, second sitting` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.
