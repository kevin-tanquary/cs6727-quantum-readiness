# CS 6727 Progress Log — 25 September 2026 (spec §3.1 ruled; `dhparam_gen` passes (T); sources 13/15)

Covers the chat of Thu 24 Sept 23:23 – Fri 25 Sept ~00:40 local, continuing from the 24 Sept second-sitting log's resume line ("Continue Window 3: program sources — `dhparam_gen`"). One ruling (spec §3.1, taken on sandbox timing and two facts the option list had missed), one measurement — `dhparam_gen` built and run against the frozen `3.5.8-O2` tree (T) — and no box closed: the sources box moves 12/15 → 13/15 and the three-rulings box is one-third done. No library builds, no apt activity. You wrote the source by hand; Claude ran the sandbox probes first, walked the changes from the `dh_agree.c` template line by line, reviewed two drafts, and compiled and mutation-tested each in the sandbox. The spec, timetable and this log were drafted by Claude from the chat and committed by you after review via `git diff --word-diff`, as on 24 Sept. Sandbox checks are GCC 13.3 / OpenSSL 3.0.13 as in every previous log. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. **(sbx)** = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** = Claude recommendation ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`22c9af6`), `corpus/generator.toml` (`5a81c82`, unchanged), `corpus/programs/CS6727_Program_Sources_Spec.md` (`27f8238`) and `corpus/programs/ecdh_agree.c` (`c309619` — the EC keygen, derive and negative-derive blocks are the starting point for `composite_tls`, together with `aes256_gcm.c` and `ecdsa_sign.c`, which the spec row names). Then state **"Continue Window 3: program sources — `composite_tls`"** (§6 item 1) — **spec §3.2 must be ruled first** (libcrypto-only composition as specified, or a libssl handshake with `libssl` added to `[linkage]`). The tables doc (v10, `814b5d1`) has not changed. Repo state at hand-off: **`cd4b845`** (this log) on top of `22c9af6` (timetable), `27f8238` (spec) and `94f42bc` (`dhparam_gen.c`). `origin/master` is at `2c83fc5` (the 24 Sept commits were pushed before this sitting) until the push (§6 item 4).

---

## 1. Spec §3.1 ruling — FIPS 186-4 on `DHX` [rec → reversed → accepted]

**Sandbox probes** (sbx, OpenSSL 3.0.13), run before anything was written, per the 24 Sept second-sitting log §7 item 1:

| Question | Result |
|---|---|
| `OSSL_PKEY_PARAM_FFC_TYPE = "fips186_4"` on a `"DH"` context | **rejected at `set_params`**: `dh_gen_common_set_params:passed invalid argument`. The type table in `dh_backend.c` binds `fips186_4` and `fips186_2` to the **`DHX`** key type; `"DH"` accepts `generator` and `group` only. `"generator"` on `DHX` is rejected the same way |
| `fips186_4` on `"DHX"`, `pbits` 2048, 5 runs | 0.525 / 0.645 / 0.595 / 0.167 / 0.347 s. Parameter object: `is_a("DHX")` 1, **`is_a("DH")` 0**, 2048 bits, size 256, security bits 112; *q* present (224 bits), `pcounter` 176, seed 28 bytes; `get_group_name` → 0 with an empty stack |
| Does the method hash? | Setting `OSSL_PKEY_PARAM_FFC_DIGEST = "SHA-512"` changes the seed length 28 → 64 bytes — the digest is consumed by the generation (FIPS 186-4 A.1.1.2 derives *p*, *q* from the seed through a hash; OpenSSL's default for *N* = 224 is SHA-224) |
| `generator` (safe prime) on `"DH"`, `pbits` 2048, **21 runs** | sorted: 0.70 0.95 1.08 1.79 3.03 3.79 5.56 6.96 12.6 15.9 17.7 19.9 21.0 21.2 25.3 26.3 29.8 37.0 37.4 39.1 **59.1** s — mean 18.4 s, median 17.7 s. The search is memoryless, so the tail is roughly exponential: P(> 120 s) ≈ 0.15 % per run, P(> 300 s) ≈ 10⁻⁷. Parameter object: `is_a("DH")` 1, 2048 bits, *q* absent, *g* = 2, `pcounter` −1 |
| Paramgen context (either type) | settables `type group priv_len pbits safeprime-generator`; **no gettables** — the read-back is on the parameter object |
| Parameter-object gettables | `bits security-bits max-size encoded-pub-key p q g j gindex pcounter hindex priv_len seed group pub priv` |
| Keygen from the parameters | `EVP_PKEY_CTX_new_from_pkey(NULL, params, NULL)` → `keygen_init` → `keygen`: 0.001–0.002 s. Key: `is_a("DHX")` 1, 2048 bits, `get_group_name` 0 (stack empty), **`EVP_PKEY_parameters_eq(pkey, params)` = 1**; two independent paramgens: `parameters_eq` 0 |
| `keygen_init` + `keygen` on the **paramgen** context instead | `keygen` returns **0 with an empty stack** (DH and DHX alike) — the §1 item 3 fallback path |
| `pairwise_check` | on a context from the key: **1**, 0.001 s; on the parameter object's context: 0; on the keygen context: 0 (the `rsa_keygen` lesson holds). `EVP_PKEY_check(key)` 1; `EVP_PKEY_param_check(params)` 1, 0.13 s DHX / 0.25 s DH |
| Named-group `DH` key (`ffdhe2048`) as the wrong-source mutation | `is_a("DH")` 1, `is_a("DHX")` 0, 2048 bits, `pairwise_check` 1 — **`parameters_eq(named, DHX params)` = −1** (type mismatch, pushes an error); against DH safe-prime params it is 0. The `parameters_eq` clause is the only in-program check that rejects a key from elsewhere |
| No `pbits` set | paramgen succeeds at **2048** on both DH and DHX — the provider default; §3.10 applies |
| No type set on `DHX` | works: 2048-bit *p*, 224-bit *q* — which method ran is invisible from the parameter object, so the program sets the type explicitly |
| `pbits` misspelt as the string `"pbitz"` | `set_params` returns 1 (unknown key ignored) |
| `pbits` 2047 / 1024 / 3072 on `DHX` | all fail at `paramgen`: `ffc_validate_LN:bad ffc parameters` — the default *N* = 224 pairs only with *L* = 2048. On `DH` (safe prime) 2047 is accepted at `set_params` and the `get_bits` assert would be the guard |
| Legacy `EVP_PKEY_CTX_set_dh_paramgen_type()` on a provider `"DH"` context | **segfaults** for `DH_PARAMGEN_TYPE_GENERATOR` and `DH_PARAMGEN_TYPE_FIPS_186_4` alike — `strcmp` on NULL inside libcrypto (gdb backtrace: `__strcmp_evex` ← libcrypto ×3 ← main). Needs `<openssl/dh.h>`; not the spec's route |

**Ruling.** Claude's first [rec] was **(a)** — safe-prime `generator` on `"DH"` with a per-program timeout (`timeout_s = 300`, one retry) — on the grounds that (b) changes the key type (`DHX`, so `is_a("DH")` fails) and puts a hash into the reachable set, contradicting the spec's "truth row unaffected either way". You observed that for what the project measures neither matters: truth is per family, both options give `DH keygen prime_bits = 2048`, and the hash is the same class as the DRBG every keygen program already reaches — an `internal` row at most, which §2.1 scores separately. On that reading it reduces to convenience, and Claude reversed to **(b)**: a program whose functional check is a coin flip between one second and a minute is the one thing in the corpus that could make a sweep flaky (every generator re-run, every C1/C8 check, the Window 8 clean-image rebuild), and a timeout-and-retry rule would be schema carried for this program alone. **You chose (b).** Consequences: `new_from_name("DHX")`, `is_a("DHX")` in both asserts; the hash inside parameter generation is treated like the DRBG — library plumbing, not a truth-row entry; **no change to the generator or `corpus/generator.toml`** — `DHX` is an OpenSSL key-type name inside the program and appears nowhere in the manifest, the truth vocabulary or the writer rules. The `dhparam_gen` config comment (`generates parameters at runtime; no named group`) could gain `(FIPS 186-4, DHX key type)` with the next config commit; cosmetic. Spec §3.1 rewritten as the ruling (§3).

## 2. `dhparam_gen` (T) — thirteenth program source

**Template walkthrough.** `dh_agree.c` (`6cef52b`) line by line: `<string.h>` dropped; contexts `pctx` (paramgen, from the name `"DHX"`), `kctx` (keygen, from the parameter object), `cctx` (check, from the key); `EVP_PKEY`s `params` and `pkey`; `OSSL_PARAM gparams[3]` (type, `pbits`, end); `size_t pbits = 2048`; the derive machinery, `dparams`, `pad`, the secret buffers and the `EVP_PKEY_eq` block all deleted; `//3. OPERATE` over the one `EVP_PKEY_paramgen` call.

**Source:** `corpus/programs/dhparam_gen.c`, `94f42bc`, 2,859 bytes, 76 lines, sha256 `3e92ea3930ab2c20d530ccb73ef6ad0214f8c025b7f3b69b2d027b75a6f8245d` — byte-identical to the mutation-set copy (git blob `bba8f85a…` reproduced in the sandbox). Six headers; no `<openssl/dh.h>`. SETUP: `OSSL_PKEY_PARAM_FFC_TYPE` = `"fips186_4"` (utf8), `OSSL_PKEY_PARAM_FFC_PBITS` (`construct_size_t`, 2048). MAKE: `new_from_name("DHX")`, `paramgen_init`, `set_params`. OPERATE: `paramgen(&params)`. Parameter assert: `is_a(params, "DHX")`, `get_bits == 2048`, `get_group_name` **returning 0** (the negative read-back — no named group). Keygen: `new_from_pkey(params)`, `keygen_init`, `keygen(&pkey)`. Key assert: `is_a(pkey, "DHX")`, `get_bits == 2048`, `parameters_eq(pkey, params) != 1`. VERIFY: `new_from_pkey(pkey)`, `pairwise_check != 1`. REPORT `dhparam_gen PASS prime_bits=%d` with `EVP_PKEY_get_bits(params)` — a true read-back, the bit length of *p*, behind the assert. `fail:` frees `cctx`, `kctx`, `pkey`, `params`, `pctx`. Three program-own checks against `dh_agree`'s six; no derive, no negative.

**Build and run** (T, outputs under the ignored `test/dhparam_gen/`):

```
$ sha256sum corpus/lib/openssl-3.5.8-O2/libcrypto.a
02bcdd4eeb80878d865a952197eac03c9d934b0b98b27754b8e99194952988f1  corpus/lib/openssl-3.5.8-O2/libcrypto.a
$ sha256sum corpus/programs/dhparam_gen.c
3e92ea3930ab2c20d530ccb73ef6ad0214f8c025b7f3b69b2d027b75a6f8245d  corpus/programs/dhparam_gen.c
$ gcc -O2 -Wall -I corpus/lib/openssl-3.5.8-O2/include -Wl,-Map=test/dhparam_gen/dhparam_gen.map -o test/dhparam_gen/dhparam_gen corpus/programs/dhparam_gen.c corpus/lib/openssl-3.5.8-O2/libcrypto.a -lpthread -ldl
$ for i in 1 2 3 4 5; do ./test/dhparam_gen/dhparam_gen; echo "exit=$?"; done
dhparam_gen PASS prime_bits=2048
exit=0
dhparam_gen PASS prime_bits=2048
exit=0
dhparam_gen PASS prime_bits=2048
exit=0
dhparam_gen PASS prime_bits=2048
exit=0
dhparam_gen PASS prime_bits=2048
exit=0
$ time test/dhparam_gen/dhparam_gen
dhparam_gen PASS prime_bits=2048

real    0m0.186s
user    0m0.186s
sys     0m0.000s
$ file test/dhparam_gen/dhparam_gen
test/dhparam_gen/dhparam_gen: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=2e9fb13748d75b5e2573f9f5535bb7b50cd12430, for GNU/Linux 3.2.0, not stripped
$ ldd test/dhparam_gen/dhparam_gen | grep -i crypto; echo "grep_exit=$?"
grep_exit=1
$ for p in DH_ ECDH_ ECDSA_ EC_ SHA256_ ossl_ffc_; do printf "%-10s %s\n" "$p" "$(nm test/dhparam_gen/dhparam_gen | grep -c " T $p")"; done
DH_        41
ECDH_      2
ECDSA_     14
EC_        153
SHA256_    4
ossl_ffc_  40
```

Compiler silent under `-Wall` (nothing between the `gcc` line and the first PASS). Both hashes match in full. `ldd` clean. Five passes; **0.186 s** (sbx 0.195 s — no asm advantage on this path: it is hashing and small-*q* primality, not 2048-bit modexp). **Counts 41 / 2 / 14 / 153 / 4 — identical to `dh_agree`, `ecdh_agree` and `ecdsa_sign`**: the sixth binary on the archive with the same numbers. **`ossl_ffc_` 40** is the FFC family's first measurement (`crypto/ffc/`, where FIPS 186-4 generation lives); it will read 40 on every static binary too, but it is the prefix a per-program reachability filter should light up on for `dhparam_gen` and nowhere else — the linked count is on record before Window 6 measures the reachable one.

**Draft errors caught before the run** (sbx, `-Wall`):

- *Draft 1* (2,834 B, `ad49e7ea…`): `grep dh_agree` / `grep '"DH"'` 0, headers and free order right — but (1) line 32 tested `!EVP_PKEY_get_group_name(params, …)`, the `dh_agree` sense, where a name must be present; here it must be absent, so the assert fired on every correct parameter object (**run: `generated parameters are not DHX / 2048 bits / unnamed`, exit 1, on parameters that were DHX, 2048 bits and unnamed** — logic); (2) line 47 `if (cctx = EVP_PKEY_CTX_new_from_pkey(…) == NULL)` without the inner parentheses: the comparison ran first, its `int` result was stored in the pointer, the `if` did not jump, and `pairwise_check(NULL)` crashed — two `-Wall` warnings (`-Wint-conversion`, `-Wparentheses`; a hard error under GCC 14), and with line 32 fixed and 47 as sent: **segfault, exit 139, nothing on either stream** — the silent-crash class from `ecdh_agree` draft 1; (3) `//3. OPERATE` missing (2 → 4).
- *Draft 2* = committed (2,859 B, `3e92ea39…`): all three fixed; `-Wall` silent at -O2 and -O0; five passes; 0.195 s; valgrind clean; full mutation set.

**Mutation check (sbx, -O2, on `3e92ea39…`):**

| Mutation | stdout | stderr | exit |
|---|---|---|---|
| `pbits = 2047` / `3072` | — | stack: `ffc_validate_LN:bad ffc parameters` | 1 / 1 |
| type `"fips186_5"` (misspelt) / `"generator"` | — | stack: `dh_gen_common_set_params:passed invalid argument` | 1 / 1 |
| `new_from_name("DH")` | — | same (`fips186_4` is DHX-only) | 1 |
| `paramgen_init` removed | — | `failed with empty OpenSSL error stack` | 1 |
| keygen on `pctx` instead of a context from `params` | — | same fallback | 1 |
| keygen from `ffdhe2048` instead of the parameters | — | `generated key is not DHX / 2048 bits / from the generated parameters` | 1 |
| same + `is_a("DHX")` on the key bypassed | — | same message **plus one stack entry** — `parameters_eq` returns −1 across key types and pushes; in the committed order `is_a` short-circuits it | 1 |
| **same + `is_a` bypassed + `parameters_eq` removed** | `PASS …` | — | **0 (expected: those two clauses are the only guards against a wrong-source key; `get_bits` and `pairwise_check` pass on it)** |
| second, independent paramgen as the key source | — | `generated key is not … from the generated parameters` | 1 (`parameters_eq` ties the key to *these* parameters) |
| group-name clause with `!` (draft 1) | — | `generated parameters are not DHX / 2048 bits / unnamed` | 1 |
| `pairwise_check` on `kctx` | — | `pairwise check failed` | 1 |
| `set_params` removed / `pbits` slot removed / key `"pbitz"` / **type slot removed** | `PASS …` | — | 0 ×4 (expected, §3.10: `pbits` defaults to 2048 and the DHX default type also yields a 2048-bit *p*, 224-bit *q* — the type string is unprovable by read-back; its guard is the loud misspelling row) |
| `parameters_eq` removed alone / tested with `!` | `PASS …` | — | 0 / 0 (expected: value 1 in the committed flow; `!= 1` guards the −1 case) |
| group-name clause removed | `PASS …` | — | 0 (expected) |
| `pairwise_check` with `!` / removed | `PASS …` | — | 0 / 0 (expected) |
| PASS prints the literal `2048` | `PASS …` | — | 0 (expected — indistinguishable here; the read-back is convention) |
| `cctx` not freed / `params` not freed | `PASS …` | — | 0; valgrind: 176 direct + 3,105 indirect / 152 + 1,765 bytes definitely lost |

Twelve fail rows on their own named checks, eleven explained passes, two leak rows. The wrong-source row is this program's "passes without checking anything" row; `is_a` + `parameters_eq` close it.

**Commit:**

```
$ git status --short
?? corpus/programs/dhparam_gen.c
$ git grep --cached -n -E '/home/[A-Za-z]'
docs/CS6727_Progress_Log_2026-09-09.md:26:…
step4b/qed-smoke/qed_smoke.log:100:…
$ git add corpus/programs/dhparam_gen.c
$ git ls-files -s corpus/programs/dhparam_gen.c
100644 bba8f85ae1747e3f6c21b65385b5f3103d327779 0       corpus/programs/dhparam_gen.c
$ git commit -m "corpus: programs/dhparam_gen.c"
[master 94f42bc] corpus: programs/dhparam_gen.c
 1 file changed, 76 insertions(+)
 create mode 100644 corpus/programs/dhparam_gen.c
```

The two accepted `/home/` lines only; `100644`.

## 3. Spec (commit `27f8238`)

Drafted by Claude from the chat on a copy of the `2fe5b70` text, reviewed by you via `git diff --word-diff`, committed unchanged. Header 13/15, "both DH programs", two remaining; `dhparam_gen` row rewritten from the committed file (DHX, the two `OSSL_PARAM`s, parameter assert with the negative read-back, keygen from the parameter object, key assert with `parameters_eq`, `pairwise_check`, six headers, (T) 25 Sept, `prime_bits` a true read-back); **§3.1 rewritten as the ruling** — the sbx timing series, the two missed facts (DHX-only; the seed hash), the ruling and its reason, the DRBG treatment, "no change to the generator or its config", and the program consequences (no context gettables, `pbits`/type in the §3.10 class with their loud guards, keygen on a context from the parameter object, `parameters_eq` as the load-bearing check, the legacy helper's segfault); §3.10 one sentence cross-referencing `dhparam_gen`; §4 item 3.

## 4. Timetable (commit `22c9af6`)

Drafted by Claude, reviewed and committed by you. Open boxes unchanged at 56 (no box closed; two edited).

- Program-sources box: **13/15**; spec `27f8238`.
- Three-rulings box: §3.1 ruled 25 Sept (FIPS 186-4 on `DHX`, no generator timeout; the two missed facts; the timing contrast; spec §3.1, this log §1); §3.2 and §3.3 open.

## 5. Corrections

- **Spec §3.1 as committed in `2fe5b70`** ("the truth row is unaffected either way"): half right — `prime_bits = 2048` holds under both options; the reachable set does not (option (b) hashes its seed). And the option list named `EVP_PKEY_CTX_set_dh_paramgen_type()`, which segfaults on a provider-side DH context in 3.0.13 (sbx) and needs `<openssl/dh.h>`; the `OSSL_PARAM` route (`OSSL_PKEY_PARAM_FFC_TYPE`) is the one the program uses. Rewritten in `27f8238`.
- **Claude, this chat — first [rec] on §3.1 was (a); reversed to (b)** after your point that scoring is unaffected either way (§1). Recorded as [rec → reversed → accepted]; the reasons for both positions are in §1 so the reversal can be audited.
- **Claude, this chat — the first re-cut of the walkthrough for (b)** was step-form and confusing; replaced by a line-by-line list against `dh_agree.c`'s numbering, which is the form that worked. Convention from here: template walkthroughs are line-by-line against the committed template.
- **24 Sept second-sitting log §7 item 1** predicted "`prime_bits` from the parameter `EVP_PKEY`" and "keygen from the parameters" — both held; it also proposed checking "whether the generated *p* is in the binary (it cannot be)". Not run: with FIPS 186-4 the parameters are fresh per run and the point is trivially true; the DH-family contrast with `dh_agree`'s static prime stands on `dh_agree`'s (T) hex search alone.

## 6. Next

1. **Window 3: program sources — `composite_tls`** next (spec §4 item 4). **§3.2 ruling first:** libcrypto-only composition (ECDH → SHA-256 → AES-128-GCM + ECDSA, as the row specifies) or a libssl handshake over a memory BIO pair with `libssl` added to `[linkage]` and a footnote on the single-library framing. The libcrypto-only version is three committed blocks joined (`ecdh_agree` keygen/derive/negative, `sha256_digest` one-shot, `aes256_gcm` encrypt/decrypt/negative tag at 128 bits, `ecdsa_sign` sign/verify/negative); the libssl version is a new shape and a config change. Sbx step for the libcrypto version: compile + mutation only; the PASS line carries four pairs.
2. **§3.3 ruling** (`negative_nocrypto`: CRC32 table in or out) before that program.
3. **[rec] `ldd` check on `des_ecb`, `aes128_cbc`, `tdes_cbc`** (22 Sept log Addendum 1 §6 item 2) — still open. `step4b/scan_sigs.py` shebang check (23 Sept log §5) — still open. Items 4–6 of the 21 Sept log §7 unchanged.
4. **Push** `94f42bc`, `27f8238`, `22c9af6`, `cd4b845` to `origin/master` (the 24 Sept six are already there). Footnote 6(a) sync of this log, the timetable, the spec, `dhparam_gen.c` to the Windows side (the 24 Sept files if not yet synced).
5. `grep -n <template name>` on every draft before compiling, and — new this sitting — `grep -n '"<old key type>"'`: a template's algorithm-name string is an output-affecting leftover of the same class as its program name.
6. Optional, next config commit: the `dhparam_gen` comment in `corpus/generator.toml` gains `(FIPS 186-4, DHX key type)`.

## 7. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/programs/dhparam_gen.c` | `94f42bc`; passes against `3.5.8-O2` (T, §2) |
| `corpus/programs/` other twelve sources | unchanged |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `27f8238` |
| `corpus/programs/` (`composite_tls`, `negative_nocrypto`) | do not exist yet |
| `corpus/generator.toml` | `5a81c82`; unchanged |
| `docs/CS6727_Timetable.md` | `22c9af6` |
| `docs/CS6727_Timetable_Closed.md` | `48023da`; unchanged; not uploaded to chats |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v10, `814b5d1`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-24.md`, `…-24b.md` | `48023da`, `2c83fc5`; unchanged |
| `docs/CS6727_Progress_Log_2026-09-25.md` | this file, `cd4b845` |
| `test/dhparam_gen/` | binary + `.map`; ignored, not committed |
| `test/ecdh_agree/`, `test/dh_agree/`, `test/ecdsa_sign/` | unchanged |
| `corpus/lib/openssl-*/` | five frozen trees; untouched (`3.5.8-O2` hash re-checked, §2) |
| `.git/config` | `core.fileMode = false` (unversioned) |
| `apt-mark showhold` | six holds, unchanged; no apt activity this session |

## 8. Commit list for this hand-off

- `94f42bc` — `corpus: programs/dhparam_gen.c`
- `27f8238` — `corpus: CS6727_Program_Sources_Spec.md` (13/15; §3.1 ruled; message lacks the `programs/` of `75a605c`/`2fe5b70`)
- `22c9af6` — `docs: CS6727_Timetable` (message lacks the `.md` of `2e307e4`)
- `cd4b845` — `docs: 25 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.
