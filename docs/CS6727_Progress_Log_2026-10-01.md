# CS 6727 Progress Log — 30 September – 1 October 2026 (the rule-set baselines measured; no perlasm order in either; `DES_Long`, not `DES_sbox`; tables doc v11)

Covers the chat of Wed 30 Sept 23:04 – Thu 1 Oct ~12:35 local, continuing from the 29–30 Sept log's resume line ("Continue Window 4: findcrypt-yara / kionactf run"). The tooling, with the `showhold` re-check that closes the 30 Sept `apt` entry (§1); the pre-registrations written before the run and the two AES probes against them (§2); the six static `sha256_digest` rows — decision 10's confirmation, with two things the pre-registration did not anticipate (§3); the negative, half-met for a reason that is itself a finding (§4); the per-rule-set coverage table, the kionactf instruction-rule result and the FLIRT-critique note (§5). Two Window 4 boxes closed, one added and closed in the same commit — the rule-set run, the tables doc v11 box, and the `-DOPENSSL_AES_CONST_TIME` probe declined (§7 item 1): open boxes **48 → 46**. No library builds, no `apt`. **Provenance:** every command in this log was run by you on Kali and pasted; Claude proposed each command and read the output. `test/yara_run.py` is yours, written from a draft Claude showed at your request. `versions.txt`, `requirements.txt`, `detector/signatures.toml`, the tables doc v11 and the timetable were produced by Claude as files from your current copies — each change listed in the chat section by section — and reviewed by you before commit; this log likewise. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`66e9ae0`), `corpus/generator.toml` (`264fd62`), `corpus/generator.py` (`1645200`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v11, `76858e1`), `detector/signatures.toml` (`b672d88`) and `versions.txt` (`a7c50cc`). The spec (`dd25b3f`) is no longer uploaded by default — §6. Then state **"Continue Window 4: remaining items, then the Window 5 freeze run"** (§7). Repo state at hand-off: `origin/master` was at `05d0f71` ("docs: 29–30 Sept progress log") when this sitting began — everything through that log is pushed; this sitting adds `a7c50cc`, `b672d88`, `76858e1`, `f269acd`, `decfef2`, `66e9ae0` and this log's second commit (§9), to be pushed after it.

---

## 1. Tooling (T 30 Sept 23:06 – 23:22)

**`apt-mark showhold` re-run** — the 29–30 Sept log §6 `apt` entry and §7 item 2:

```
$ apt-mark showhold
binutils
clang
gcc
gcc-15
libc6-dev
openjdk-21-jdk
```

Six holds, unchanged; the failed `xxd` install changed nothing. **Closed.**

**`yara`.** `which yara` → nothing; `python3 -c "import yara"` in the harness venv → `ModuleNotFoundError`. So the install is `pip`, into the harness venv — not `apt` (timetable footnote 2), and not the QED venv, which is the pinned Python 3.10 environment whose job is to reproduce QED's angr install and should carry nothing else:

```
$ source .venv/bin/activate
$ pip install yara-python
Collecting yara-python
  Downloading yara_python-4.5.4-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl.metadata (2.8 kB)
Downloading yara_python-4.5.4-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl (2.3 MB)
Successfully installed yara-python-4.5.4
$ python3 -c "import yara; print(yara.__version__)"
4.5.4
$ pip freeze | grep -i yara
yara-python==4.5.4
```

A `cp313` manylinux wheel with `libyara` bundled — no source build, so no `libyara-dev` from `apt`, which was the one way this step could have broken footnote 2. The `yara` command-line tool is *not* installed (it has no pip route); the scan is a ten-line script (§2). Consequence for the Window 8 reproducibility box: there are **two** venvs — the QED venv (Python 3.10, uv-managed, `qed-requirements.txt`) and the harness venv (`.venv`, Python 3.13, `requirements.txt`) — and the box's "Python 3.10 venv creation" named only the first. `requirements.txt` gains `yara-python==4.5.4`; `versions.txt` gains a `# 2026-10-01` block naming the venv, the wheel and the two clones below. Both in `a7c50cc`. Timetable box extended (`f269acd`).

**The two rule sets**, cloned outside the repo (footnote 6(b) by analogy — third-party trees under `$HOME/cs6727-scratch/`, never under `git status`):

```
$ cd $HOME/cs6727-scratch
$ git clone https://github.com/polymorf/findcrypt-yara.git
$ git -C findcrypt-yara rev-parse HEAD
044644b9c52ae3e7b2305bac15b0c12c9e31a282
$ sha256sum findcrypt-yara/findcrypt3.rules
65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886  findcrypt-yara/findcrypt3.rules
$ git clone https://github.com/kionactf/crypto-detection.git
$ git -C crypto-detection rev-parse HEAD
1b1c7bfede7133f097ed823bed64df92f4a4bc96
$ find crypto-detection -name '*.yar*' -o -name '*.rules' | xargs sha256sum
  … 19 files: yararules/rules.yar (13187461…) and nine {family}_common.yar / {family}_x64.yar pairs
     under aes/ base64/ chacha/ des/ md5/ rc4/ sha1/ sha2/ sha3/ …
$ cat crypto-detection/yararules/rules.yar
include "./aes/aes_x64.yar"
include "./aes/aes_common.yar"
  … 18 includes, one per rule file …
```

Two things visible before a single rule ran, both pre-registered in the chat as facts about the rule sets rather than results of the run: **kionactf has rule directories for AES, Base64, ChaCha, DES, MD5, RC4, SHA-1, SHA-2 and SHA-3 — and nothing for RSA, ECC or DH**, so on those three families it is silent on every binary by construction, as findcrypt is on RSA; and every kionactf family ships a `_common.yar` (constants) and an `_x64.yar` (instruction patterns), with a `yara_match_on_function_scope_radare2.py` beside them — the `_x64` rules are meant to be matched per function, and over a 5 MB static image they will behave differently from the author's intent (§5).

## 2. Pre-registrations, and the two AES probes against them (T 1 Oct, 10:29 – 11:51)

### 2.1 What was written down before the run

Read from the rule files, lined up against the 30 Sept grid (29–30 Sept log §4.4):

```
$ head -40 crypto-detection/yararules/aes/aes_common.yar
rule RijnDael_AES              $c0 = { A5 63 63 C6 84 7C 7C F8 }                     ← Te0 C-order
rule RijnDael_AES_CHAR         $c0 = { 63 7C 77 7B F2 6B 6F C5 … 9C A4 72 C0 }       ← forward S-box, 32 bytes
rule RijnDeal_AES_rev_mixcolumn $c0 = { 50 A7 F4 51 53 65 41 7E }                    ← Td0 C-order
rule RijnDeal_AES_rev_sbox     …                                                      ← inverse S-box
$ grep -n -A6 -E '^rule (RijnDael|AES)' findcrypt-yara/findcrypt3.rules | grep -E 'rule|\$'
1048:rule RijnDael_AES           $c0 = { A5 63 63 C6 84 7C 7C F8 }
1059:rule RijnDael_AES_CHAR      $c0 = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0 }
1070:rule RijnDael_AES_CHAR_inv  (bytes cut off by the grep — see §6)
1082:rule RijnDael_AES_LONG      $c0 = (the same 32 forward S-box bytes)
1093:rule RijnDael_AES_LONG_inv  $c0 = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB 7C E3 39 82 9B 2F FF 87 34 8E 43 44 C4 DE E9 CB }
1104:rule RijnDael_AES_RCON      $c0 = { 8D 01 02 04 08 10 20 40 80 1B 36 6C D8 AB 4D 9A }
```

| table | findcrypt rule | kionactf rule | expected on `aes_b1` (asm) | expected on `aes_b2` (`no-asm`) |
|---|---|---|---|---|
| Te0 C-order | `RijnDael_AES` | `RijnDael_AES` | — | fires |
| Td0 C-order | — | `RijnDeal_AES_rev_mixcolumn` | — | fires |
| forward S-box | `_CHAR`, `_LONG` | `RijnDael_AES_CHAR` | fires | — (30 Sept: `aes_core.c` stores no forward box as bytes) |
| inverse S-box | `_LONG_inv` (and `_CHAR_inv`, assumed) | `rev_sbox` | fires | fires |
| RCON bytes | `_RCON` | — | — (OpenSSL stores `rcon` as 32-bit words) | — |
| **perlasm Te order** | **—** | **—** | — | — |

The last row is the headline, stated before the run: neither baseline has a pattern for the byte order every stock x86 OpenSSL uses, so on an asm build both see AES only through the S-boxes. `detector/signatures.toml` is the only one of the three lists with all three forms.

**Negative** (spec §3.3 pre-registration): `CRC32_table` and `CRC32_poly_Constant` fire, nothing else. No kionactf pre-registration was made for the negative; it had not been read for CRC32 rules, and has none (§4).

**Six `sha256_digest` rows** (decision 10): identical hits on all six.

### 2.2 The instrument

```python
#!/usr/bin/env python3
# test/yara_run.py — run a YARA rule file over binaries; print rule, string id, hit count
import sys, yara
rules_path, *binaries = sys.argv[1:]
rules = yara.compile(filepath=rules_path)
for b in binaries:
    print(f"== {b}")
    for m in rules.match(b):
        for s in m.strings:
            print(f"  {m.rule:40} {s.identifier:8} {len(s.instances)}")
```

Under the ignored `test/`, same standing as `sig_grid.py` (footnote 6(g)); the pasted output is the evidence. The committed findcrypt runner is Window 6 work — a harness tool writing `results.jsonl` rows with `tool: findcrypt-yara`. The step 4B probes turned out to be `step4b/aes_b1_stripped` and `step4b/aes_b2_stripped` (the 30 Sept hand-off had them under `test/`). Run once per rule set from the repo root over the nine files — `step4b/aes_b1_stripped`, `step4b/aes_b2_stripped`, `test/negative_nocrypto/negative_nocrypto`, and `3.5.8-O0__sha256_digest__C3`/`C4`, `3.5.8-O2__…__C7`/`C8`, `3.5.8-LTO__…__C11`/`C12` under `corpus/bin/` — with `| tee test/findcrypt_run.txt` and `test/kionactf_run.txt`.

### 2.3 The two AES probes — exactly as pre-registered

findcrypt, the AES rules only (the rest of each block is §3's noise):

```
== step4b/aes_b1_stripped
 DES_Long                                 $c0      1
 RijnDael_AES_CHAR                        $c0      4
 RijnDael_AES_LONG                        $c0      4
 RijnDael_AES_LONG_inv                    $c0      4
== step4b/aes_b2_stripped
 DES_Long                                 $c0      1
 RijnDael_AES                             $c0      1
 RijnDael_AES_LONG_inv                    $c0      1
```

asm: forward box 4, inverse 4, no `RijnDael_AES`. `no-asm`: `Te0` 1, inverse (Td4) 1, no forward box. `_RCON` silent on both; `_CHAR_inv` silent on both — the one cell off the table, resolved in §6 (it is not a constant rule). The counts are the 30 Sept grid's (4 / 4 / 0 and 0 / 1 / 1).

kionactf, the AES rules only *[paste from `test/kionactf_run.txt`: the `== step4b/aes_b1_stripped` and `== step4b/aes_b2_stripped` blocks, AES rules]*: `aes_b2` fires `RijnDael_AES` (Te0), `RijnDeal_AES_rev_mixcolumn` (Td0), `rev_sbox`, and rules findcrypt does not have — `TE1`/`TE2`/`TE3`, `TD1`/`TD2`/`TD3` and `rcon_32bit`, all 1 hit, all C-order; no forward S-box. `aes_b1` fires `RijnDael_AES_CHAR` 4, `rev_sbox` 4, and no C-order table rule — but three rules from `aes_x64.yar`: `AES_bytecode_openssl_x64`, `AES_openssl_vpaes_x64` and `AES_bytecode_AESNI_x64` (hundreds of hits; `aesenc`/`aesdec` opcodes). So the headline stands for the constant rules of both sets, with a refinement for kionactf: it sees the asm build by a second route, instruction patterns written against OpenSSL's own assembly. One oddity: `AES_bytecode_AESNI_x64 $c2` hit once on the `no-asm` build; its condition is `$c0 or $c1 or $c2 or $c3` and `$c2 = {c4 ?2 ?? dc ??}` has about 20 bits of specificity after the wild-cards — roughly five chance hits expected in 5 MB, so one hit is noise, and the rule reports AES-NI on a build that has none.

## 3. The six `sha256_digest` rows — decision 10 confirmed, with two qualifications (T 1 Oct)

**findcrypt** (`test/findcrypt_run.txt`). The same rules fire on all six rows — Blowfish, MD5, RIPEMD-160, SHA-1, SHA-256, SHA-512, Whirlpool, `DES_Long`, `RijnDael_AES_CHAR`/`_LONG`/`_LONG_inv`, Base64, TEA, Salsa20 — on a program that only hashes with SHA-256. That is the Table 3b "incidental" result, and it comes free: once `libcrypto.a` is linked the whole constant zoo is in the image (spec §3.15 from the baseline's side). Two differences across the six, neither reversing the decision:

1. **`OpenSSL_DSA` fires on C3, C7 and C11 only** — the unstripped rows — and its strings are `$a…`, ASCII. It is matching symbol names in `.symtab`:

```
== corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3
 OpenSSL_DSA                              $a1      1
 OpenSSL_DSA                              $a4      16
 …
== corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C4
 (no OpenSSL_DSA lines)
```

So findcrypt is **not** symbol-blind: its string rules read symbols. The tables doc's "stripped and unstripped scores should be identical" holds for the constant rules — the rules that carry in-vocabulary families. DSA is out of vocabulary; C3 = C4, C7 = C8, C11 = C12 on everything else; no Table 1 cell moves. Tables doc v11 Table 1 note.

2. **Counts are not optimization-invariant, even on an identical rule set.** `MD5_Constants`/`RIPEMD160_Constants`/`SHA1_Constants` `$c4`–`$c8` hit 4× on C3/C4 and 1× on the four -O2/LTO rows; `SHA256_Constants $c_be_*` 6 vs 4; `RIPEMD160_Constants $c9` and `SHA1_Constants $c9` 2 on C3–C8 and **22** on C11/C12. These strings are the shared `67452301…` initial values, hit as immediates in code, not as tables — `-O0` emits them per `*_Init` function, `-O2` folds them (hypothesis, not measured; the member set is identical, so it is not linkage), and LTO inlines a function carrying the immediate into many call sites. **Consequence:** Table 3b is scored on rule *presence* per family, not instance counts — counts measure the compiler. Tables doc v11 Table 3b note.

**kionactf** (`test/kionactf_run.txt`). C7 = C8 = C11 = C12 at the rule level. **C3/C4 differ:** no DES rule fires at all on the -O0 rows — `DES_bytecode_openssl_x64` and `_2` are present on the four -O2/LTO rows and absent on both -O0 rows, over the same 852 members, and kionactf's DES *constant* rule fires nowhere on OpenSSL (its layout is not `SPtrans`, as findcrypt's `DES_sbox` is not — §6). Those are instruction patterns; `des_enc.c` compiled at -O0 is different code from -O2, and the rules were evidently written against optimized output. Its perlasm-targeted AES and SHA-2 instruction rules fire identically on all six, because hand-written assembly does not change with the compiler's `-O`. That is the Q4 split — asm survives, C does not (11 Sept log §1: FID 7.4 % cross-opt survival, all perlasm) — in a second tool, and the tool is the one whose README claims to have solved it (§5). Stripping: rule sets identical within each pair; a few short-pattern counts move (`SHA3_constants $c20` ~1900, `Chacha_256_constant_32bit`, Base64) because one- and two-byte patterns also match inside `.symtab`. Same scoring conclusion.

**Decision 10 holds:** every rule that reports a family fires identically on all six rows for both sets' constant rules; C11/C12 match C7/C8 exactly in both, so LTO dropped no table. The six-row findcrypt column is sound. The decision's rationale sentence "the only way its output can differ across the six static rows is LTO" is true of constant rules and is now so qualified (tables doc v11 §10). The kionactf C3/C4 gap is not LTO and not the decision's concern; it is a related-work result (§5).

## 4. The negative — half-met, and the half that failed is a byte-order finding (T 1 Oct)

```
== test/negative_nocrypto/negative_nocrypto
 CRC32_poly_Constant                      $c0      2
```

`CRC32_poly_Constant` fired; **`CRC32_table` did not.** The table is a correct `uint32_t[256]` (the program's runtime rebuild checks it, spec §3.3), so the suspect was the rule, and the rule text settles it:

```
$ grep -n -A9 'rule CRC32' findcrypt-yara/findcrypt3.rules | grep -E 'rule|\$|condition'
137:rule CRC32_poly_Constant {      $c0 = { 2083B8ED }
149:rule CRC32_table {              $c0 = { 00000000 77073096 EE0E612C 990951BA 076DC419 }
161:rule CRC32_table_lookup {       $c0 = { 8B 54 24 08 85 D2 7F 03 33 C0 C3 … }   (32-bit code: mov edx,[esp+8] …)
```

`CRC32_table`'s pattern is the bytes `00 00 00 00 77 07 30 96 …` — the textbook big-endian form. The program's word table is stored `00 00 00 00 96 30 07 77 2C 61 0E EE …`. On x86 a CRC-32 word table can never match it; only a byte-array table or a big-endian build would. It is the AES `Te` lesson (1 Sept log §4) in a third rule. `CRC32_poly_Constant` is `20 83 B8 ED` — correctly little-endian — and its two hits are the polynomial as an immediate in the rebuild loop plus `C[128]`, which in a reflected table *is* the polynomial; so the table is detected after all, through one entry, by the other rule. `CRC32_table_lookup` is 32-bit code and can never fire on x86-64. The spec §3.3 pre-registration ("both fire") and the 25 Sept (V) reading are corrected in §6; the (V) read was right about the words and did not check the bytes.

**kionactf** has no CRC32 rule, so the planted tempter is invisible to it. It fired instead *[paste from `test/kionactf_run.txt`: the negative block]* `rc4_ksa`, all four strings once each:

```
$ grep -rn -A12 -E '^rule (rc4_ksa|AES_bytecode_AESNI_x64)$' crypto-detection/yararules | grep -E 'rule|\$|condition'
rc4/rc4_x64.yar:2:rule rc4_ksa
rc4/rc4_x64.yar-8-         $s0 = { 3d 00 01 00 00 } // cmp eax, 256
rc4/rc4_x64.yar-9-         $s1 = { 81 f? 00 01 00 00 } // cmp {ebx, ecx, edx}, 256
rc4/rc4_x64.yar-10-        $s2 = { 48 3d 00 01 00 00 } // cmp rax, 256
rc4/rc4_x64.yar-11-        $s3 = { 48 81 f? 00 01 00 00 } // cmp {rbx, rcx, …}, 256
rc4/rc4_x64.yar-13-        any of them
aes/aes_x64.yar:15:rule AES_bytecode_AESNI_x64
aes/aes_x64.yar-20-        $c0 = {66 0f 38 dc ??}//aesenc      $c1 = {66 0f 38 de ??}//aesdec
aes/aes_x64.yar-22-        $c2 = {c4 ?2 ?? dc ??}//vaesenc     $c3 = {c4 ?2 ?? de ??}//vaesdec
aes/aes_x64.yar-25-        $c0 or $c1 or $c2 or $c3
```

`rc4_ksa` is "a loop that compares a counter with 256," condition `any of them`. The negative has three 256-entry tables (`T`, `C`, `seen`); every library binary has fifty. The rule has no discrimination — it reports RC4 on any 256-entry initialisation. For Table 3a that is a real cell (a report on a crypto-free binary) from a rule nobody planted for, and the reason is the rule, not the tempters. Out of vocabulary, so it sits under the Window 7 scoring rule with CRC32. Tables doc v11 Table 3a note.

## 5. Per-rule-set coverage; the kionactf FLIRT critique (1 Oct)

The box's deliverable, confirmed by §2–§4:

| | findcrypt-yara `044644b` | kionactf `1b1c7bf` |
|---|---|---|
| AES, asm build | fwd S-box, inv S-box | fwd S-box, inv S-box; + 3 instruction rules (perlasm / vpaes / AES-NI) |
| AES, `no-asm` build | `Te0`, inv S-box | `Te0`–`Te3`, `Td0`–`Td3`, `rcon`, inv S-box |
| perlasm `Te` order | — | — |
| DES on OpenSSL | `DES_Long` (constant, `SPtrans[1]`; all six rows) | instruction rules only; silent at -O0 |
| SHA-2 | constants, all six rows | constants + perlasm instruction rules, all six rows |
| RSA / ECC-P256 / DH | silent — no rules | silent — no rules |
| symbol sensitivity | `OpenSSL_DSA` string rule (`.symtab`) | short patterns match inside `.symtab` (counts only) |
| negative | `CRC32_poly_Constant` only | `rc4_ksa` (unplanned) |

Four things to say in the report's related-work "rule-set gap" paragraph, each measured here on the project's own corpus rather than quoted from a README: both tools were written against plain-C crypto and never checked against the OpenSSL that ships (no perlasm order; a big-endian CRC32 table); neither can report the three families a quantum-readiness inventory is about; their counts are compiler artefacts; and both cry wolf on a crypto-free binary.

**`DES_Long` located.** The rule's bytes `10 80 10 40 00 00 00 00 00 80 10 00 …` are not the `signatures.toml` row (`00 08 08 02 …`, `SPtrans[0]`):

```
$ LC_ALL=C grep -obUaP '\x10\x80\x10\x40\x00\x00\x00\x00\x00\x80\x10\x00' corpus/bin/3.5.8-O0/3.5.8-O0__tdes_cbc__C3
4656800:…
```

`DES_SPtrans` is at `0x470da0` = 4656544 (29–30 Sept log §4.3); 4656800 − 4656544 = 256 = one 64-word box. findcrypt anchors on the first 16 words of **`SPtrans[1]`**; the project's row on the first 8 of `SPtrans[0]`. Same table, same `des_enc.o`, different box; count 1 on every library binary in both runs is consistent. `DES_sbox` (`00 04 01 01 …`) is a textbook layout OpenSSL does not use and never fires. `signatures.toml` DES row note corrected (`b672d88`); timetable Window 7 box corrected (`f269acd`); the 28–29 Sept log §3 and spec §3.15 sentences superseded by §6.

**FLIRT-critique note** (kionactf README lines 15–27, commit `1b1c7bf`, read in the sitting):

> However, not only well-known constants for crypto libraries are included in the signatures, we add signatures based on *assembly codes*. … As already indicated by A.Adamov [VB2018], some binary might evade detection by some crypto patterns (simple bytecode signature matching or call graph analysis). For example, use registers different from original one; swap instructions if the order does not matter; move instructions to new functions and call the function; insert no meaning instructions. … We create yara rules by extracting distinctive instructions and applying wild-cards for not relying specific registers. This enables us to identify crypto more robust comparing with the approach such as FLIRT.

The author's claim: whole-function signature matching (FLIRT — IDA's function-hash matching; Ghidra Function ID is the same idea, and the project's RSA channel) fails under register renaming, instruction reordering, outlining and junk insertion, cited as deliberate ransomware evasions; the answer is hand-written instruction-pattern rules with register wild-cards. The relevance to this project: those four transformations are exactly what a compiler does between `-O0` and `-O2` with nobody evading anything — register allocation, scheduling, inlining and outlining — so an independent tool author is on record that the FID channel's weakness is structural, not a tuning problem, which is Q4's conclusion (178 / 7.4 % cross-opt survival, perlasm only, C 0 %) from the other direction. Two caveats to write beside it, because the critique cuts both ways: the proposed fix is hand-crafted per algorithm per architecture and the shipped set has no RSA, ECC or DH rules — the critique says FID is fragile, and the alternative on offer does not cover the families where FID is the project's only channel; and §3 measured the fix against itself — kionactf's own DES instruction rules are optimization-dependent, firing at -O2/LTO and not at -O0, with only the perlasm-targeted rules holding across levels. The Window 8 "structure-based matching" paragraph (normalized instruction sequences, CFG shape, constant anchoring) is the answer to both. Feeds the FID-honesty sentence in the evaluation chapter and the rule-set-gap paragraph in related work.

**Window 4 rule-set box — closed** on this section (timetable `f269acd`). Tables doc v11 (`76858e1`) carries §2–§5 into Tables 1, 3a, 3b, §3.3, §9 and §10, together with the 29–30 Sept log's §7 item 8 and the 28–29 Sept log's §7 item 4; the timetable gains a "Tables doc v11" box, ticked in the same commit — the seventh of its kind, the first in Window 4.

## 6. Corrections

- **29–30 Sept log §6, the `apt` entry** — closed by §1: six holds, package state unchanged.
- **29–30 Sept log §7 item 7 (spec §3.15 edits) — retired, not done.** The spec was written to build and test the fifteen programs and that job finished 26 Sept; §3.13–§3.15 are corpus-level findings that landed there because that was where the writing was. No new content goes into the spec from this sitting on: findings go in the log, corrections in a log's §6, and the tables doc §9 carries what the schema needs (v11 does so for `linked_not_reachable`). The §3.15 corrections that item named — "expected to show the same 852" measured on fourteen programs; `aes_core.o` and `aes_cbc.o` only — stand in the 29–30 Sept log §1, §2 and §6 as the superseding record. Longer term (Window 6 or 8 housekeeping, no box yet): §3.13–§3.15 belong in the tables doc §9 or a `corpus/README`, with the spec left as the historical program contract. The spec leaves the default upload list (resume line).
- **Spec §3.3 pre-registration, "`CRC32_table` and `CRC32_poly_Constant` fire"** — and the 25 Sept (V) reading behind it. `CRC32_table` cannot fire on an x86 word table (§4); only `CRC32_poly_Constant` does, via the polynomial immediate and `C[128]`. The 25 Sept entry wrote the polynomial as `ED B8 83 20` — the number's hex — where the rule's bytes are `20 83 B8 ED`; same value, and the error is the one that mattered for the table rule. Spec not edited (above); this entry supersedes.
- **28–29 Sept log §3, 29–30 Sept log §4.3, spec §3.15, `signatures.toml` DES row, timetable Window 7 box — "the bytes findcrypt's `DES_sbox` rule fires on".** The rule is `DES_Long`, on `SPtrans[1]`; `DES_sbox` never fires on OpenSSL (§5). The 25 Sept (V) read of the rule file named the wrong DES rule and nothing checked it until the run. `signatures.toml` (`b672d88`) and the timetable (`f269acd`) fixed; the two logs and the spec superseded by this entry.
- **Tables doc v4–v10 Table 1, "findcrypt does not read symbols, so its stripped and unstripped scores should be identical"** — true of its constant rules; `OpenSSL_DSA` is a string rule over `.symtab` (§3). Qualified in v11. Decision 10's "only LTO could differ" sentence qualified the same way.
- **Timetable Window 8 reproducibility box, "Python 3.10 venv creation"** — that is the QED venv; the harness venv is Python 3.13 and `requirements.txt`. Extended in `f269acd` (§1).
- **29–30 Sept log §7 item 1 and the Window 4 box text — `aes_b1_stripped`, `aes_b2_stripped` with no directory / under `test/`** — they are `step4b/aes_b1_stripped` and `step4b/aes_b2_stripped`. Found by `ls`; no file was made or moved.
- **Claude, this chat — `test/yara_run.py` "will be in the repo".** It is under the ignored `test/`, same standing as `sig_grid.py`; the committed findcrypt runner is a Window 6 harness tool. Corrected in chat before the file was written.
- **Claude, this chat — `RijnDael_AES_CHAR_inv` pre-registered as an inverse-S-box constant rule firing on both builds.** Its pattern (`48 38 47 00 88 17 33 D2 8A 56 0D …`) is 32-bit x86 code — one compiler's inverse-SubBytes loop — mislabelled by its name; it cannot fire on x86-64 and did not. `_LONG_inv` is the inverse-S-box constant rule and fired as expected. findcrypt also carries instruction-pattern rules, and this one is misfiled among the constants.
- **Claude, this chat — the kionactf `grep -rn` output carried literal home paths** (the recursive grep prints absolute paths). Rewritten relative to the clone in §4 before commit (footnote 6(c)); `git grep --cached` checked on every commit this sitting.
- **Claude, this chat — minor.** Proposed `ls test/ step4b/ | grep aes_b` after already assuming `test/`; the files were in `step4b/`. Said the `_LONG` and `_CHAR` forward-S-box rules "presumably differ only in condition" — not checked; both fired identically on every asm-build file, which is all the run needed.

## 7. Next

1. **Window 4, remaining:** the `-DOPENSSL_AES_CONST_TIME` probe — **declined** 1 Oct, 12:44 **[rec → accepted]**: a throwaway `no-asm` build with the constant-time AES compiled in would be the first AES binary with no lookup table at all; its expected result — every AES row of `detector/signatures.toml` at 0, the constant channel blind by construction rather than by byte order — is already stated in tables doc §3.3, and the question it asks, whether a library ships tables at all, is the one the mbedTLS future-work slice carries properly (tables doc §4.1, v11); one evening against the 3 Oct limit for a measured zero in place of a predicted one. Box ticked in `66e9ae0`. Still open: the instructor's answer on single-library scope, or the escalation note; the CCC/NSF skim (arXiv 1909.07353). The scope answer is the one that must not slip.
2. **Window 5 — the freeze run, Fri 3 Oct hard limit.** Unblocked by the 29–30 Sept log §1: `python3 corpus/generator.py --split all --probes --manifest corpus/manifest.jsonl` (the exact invocation to be settled before it runs — `--split all` with `--probes` is the full run rule 11 applies to); 240 + 5; sha256 manifest; held-out directory sealed; freeze date in the repo; snapshot exported.
3. **Window 3, remaining:** QED cryptolib JSON lookup; ML-QED-Lite skim; Näther; Hasan. None gates the freeze.
4. **Push**: `a7c50cc`, `b672d88`, `76858e1`, `f269acd`, this log.
5. **Open, yours to rule, no box:** whether kionactf becomes a fourth tool column (tables doc v11 records it as a related-work comparison; the run cost is the same as findcrypt's and the harness would carry it as `tool: kionactf`; against it, a column with no RSA/ECC/DH rules and opt-dependent DES cells needs explaining on every read). The tables doc §9 example row still shows `target`, `build_flags` and `path`, which the writer does not emit (`strip_of`, `providers`, `source_sha256`, `build_command` are what it writes) — a Window 6 pass when the harness first reads the file.
6. **Optional, no box:** the Window 8 rule-set-gap paragraph can now be drafted from §5's table; `scan_sigs.py --objects` to name the `.o` files behind the four forward-S-box copies (29–30 Sept log §7 item 9, carried); the `ecp_nistz256_precomputed` row (carried).
7. Carried unchanged: 27–28 Sept §7 items 4, 5, 7.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `versions.txt`, `requirements.txt` | `a7c50cc`; the `# 2026-10-01` block; `yara-python==4.5.4` |
| `detector/signatures.toml` | `b672d88`, `100644`; 11 rows; DES row note |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v11, `76858e1` |
| `docs/CS6727_Timetable.md` | `66e9ae0`; 46 open |
| `docs/CS6727_Progress_Log_2026-10-01.md` | this file |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `dd25b3f`; frozen as the program contract; no further edits (§6) |
| `corpus/generator.toml`, `corpus/generator.py` | unchanged, `264fd62` / `1645200` |
| `test/yara_run.py`, `test/findcrypt_run.txt`, `test/kionactf_run.txt` | the instrument and its two outputs; ignored |
| `step4b/aes_b1_stripped`, `step4b/aes_b2_stripped` | the 1 Sept probes, untouched |
| `$HOME/cs6727-scratch/findcrypt-yara/`, `crypto-detection/` | clones at `044644b` / `1b1c7bf`; outside the repo |
| `.venv` | harness venv, Python 3.13; `yara-python` 4.5.4 added |
| `apt-mark showhold` | six holds, pasted (§1) |

## 9. Commit list for this hand-off

- `a7c50cc` — `tooling: yara-python 4.5.4 (harness venv); findcrypt-yara 044644b; crypto-detection 1b1c7bf` (`versions.txt`, `requirements.txt`; 8 insertions)
- `b672d88` — `detector: signatures.toml — DES row note: findcrypt's DES_Long is SPtrans[1], not DES_sbox` (1 line)
- `76858e1` — `docs: tables doc v11 — decisions 10 and 11; findcrypt all six static rows; rule-set run; Table 3b on rule presence; future work mbedTLS/wolfSSL` (42 insertions, 14 deletions)
- `f269acd` — `docs: CS6727_Timetable.md` (5 lines: header date; rule-set box ticked; Tables doc v11 box added and ticked; Window 7 scoring box `DES_Long`; Window 8 venv box extended)
- `decfef2` — `docs: 30 Sept – 1 Oct progress log` (this file, first form)
- `66e9ae0` — `docs: CS6727_Timetable.md` (1 line: the `-DOPENSSL_AES_CONST_TIME` box ticked as declined; 47 → 46 open)
- `docs: 30 Sept – 1 Oct progress log — probe ruling; timetable 66e9ae0` (this file, second form: header count, resume line, §7 item 1, §8, this list)
- then `git push`

Order was evidence before the document that cites it: tooling, the data file, the tables doc (whose version box the timetable ticks by hash), the timetable, the log. Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`.
