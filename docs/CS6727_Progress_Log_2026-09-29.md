# CS 6727 Progress Log — 28–29 September 2026 (`linked_not_reachable` family map; one Window 3 box closed)

Covers the chat of Mon 28 Sept 22:52 – Tue 29 Sept ~22:40 local, continuing from the 27–28 Sept log's resume line ("Continue Window 3: `linked_not_reachable` family map"). Measurement before design (§1: the member names in the real maps, and one finding — every OpenSSL-calling program links the same 852 members), the rule table's shape and its config home (§2), the eight rules written family by family against those names (§3), the generator change (§4), and the (T) run that closes the box (§5). One box closed, none added — open boxes **53 → 52**. No library builds, no apt activity. **Provenance:** the config rows, the comment blocks, the `validate_config` loop and the new `linked_not_reachable` body were written by you to Claude's walkthrough; Claude proposed each pattern, checked its `grep` against the 852, ran the finished function against synthetic maps in its sandbox, and wrote none of the committed config or script. The spec, timetable and this log were drafted by Claude and committed by you after `git diff --word-diff` review, as before. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (`eb09702`), `corpus/generator.toml` (`264fd62`), `corpus/generator.py` (`1645200`) and `corpus/programs/CS6727_Program_Sources_Spec.md` (`dd25b3f`). Then state **"Continue Window 3: 15/15 at C1 and C8"** (§7 item 1). Repo state at hand-off: this log on top of `eb09702` (timetable), `dd25b3f` (spec), `1645200` (generator), `264fd62` (config). `origin/master` was at `44be7ff` when this sitting began — the 26 Sept four and the 27–28 Sept six are pushed (§7 item 5); today's five are not.

---

## 1. The member names, measured (T 28 Sept, 23:01–23:18)

Before any rule was written, the archive members named in the real maps were extracted the same way the stub extracts them (the text inside `libcrypto.a(…)`), sorted and de-duplicated, under the ignored `test/` (footnote 6(g)):

```
$ grep -o 'libcrypto\.a([^)]*)' corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3.map | sed 's/^.*(//; s/)$//' | sort -u > test/members_c3.txt
$ wc -l test/members_c3.txt
852 test/members_c3.txt
$ sed 's/-lib-.*//' test/members_c3.txt | sort | uniq -c
     24 libcommon
    658 libcrypto
    147 libdefault
     23 liblegacy
```

852 = the stub's count. The 23 `liblegacy` members were not expected — Claude's walkthrough had predicted none for a program that never loads the legacy provider — and they are the first finding: with the frozen builds' `enable-legacy` (spec §3.6) the legacy provider is compiled into `libcrypto.a`, and the provider registry references its init function, so it is linked whether or not a program activates it. Four of the 23 are DES (`cipher_des`, `cipher_des_hw`, `cipher_desx`, `cipher_desx_hw`); the other nineteen are out of vocabulary (Blowfish, CAST5, IDEA, RC2, RC4, RC4-HMAC-MD5, SEED, MD4, MDC-2, Whirlpool, PBKDF1, PVK).

**One member set.** The same extraction on the `des_ecb` and `tdes_cbc` C3 maps (built into `test/lnr_probe.jsonl`, 2/2, exit 0) and on the `sha256_digest` C7 and C11 maps:

```
$ wc -l test/members_des_c3.txt test/members_tdes_c3.txt test/members_c7.txt test/members_c11.txt
  852 (each)
$ comm -3 test/members_c3.txt test/members_des_c3.txt  | wc -l
0
$ comm -3 test/members_c3.txt test/members_tdes_c3.txt | wc -l
0
$ comm -3 test/members_c3.txt test/members_c7.txt      | wc -l
0
$ comm -3 test/members_c3.txt test/members_c11.txt     | wc -l
0
```

Every static image of an OpenSSL-calling program links the same 852 members — the same names, not just the same count — regardless of program and regardless of optimization level. The mechanism is the one spec §3.14 measured from the other side: the first EVP fetch initialises the default provider, whose registration table names every algorithm implementation, and the closure of those references is the whole library. The program decides nothing about what is *linked*; it decides only what is *reachable* — which is the distinction `linked_not_reachable` exists to record. Two consequences: the rule table has to be right on exactly one list of names, and the C11 half of the box's test case is settled by construction — mapping is by member name, the member set is identical, so the LTO section-level renames (`.lto_priv.N`, `.constprop.N`) cannot reach the result. The remaining twelve OpenSSL programs are expected to show the same 852; the `.lnr.log` on every static row records the count, and the 15/15 run (§7 item 1) will show fourteen at 852 and the negative at 0, or name the exception.

**The awkward names.** Four greps on the 852 shaped the table:

```
$ grep -E 'set_key|ecb3_enc|des_enc|cbc_enc|ecb_enc|cfb64ede|ofb64ede|xcbc' test/members_c3.txt
libcrypto-lib-cfb64ede.o  libcrypto-lib-des_enc.o  libcrypto-lib-ecb3_enc.o  libcrypto-lib-ecb_enc.o
libcrypto-lib-e_xcbc_d.o  libcrypto-lib-ofb64ede.o  libcrypto-lib-set_key.o  libcrypto-lib-xcbc_enc.o
$ grep -E 'aesni-sha|hmac_sha|legacy_sha' test/members_c3.txt
libcrypto-lib-aesni-sha1-x86_64.o  libcrypto-lib-aesni-sha256-x86_64.o  libcrypto-lib-e_aes_cbc_hmac_sha1.o
libcrypto-lib-e_aes_cbc_hmac_sha256.o  libcrypto-lib-legacy_sha.o  libdefault-lib-cipher_aes_cbc_hmac_sha1_hw.o
libdefault-lib-cipher_aes_cbc_hmac_sha256_hw.o  libdefault-lib-cipher_aes_cbc_hmac_sha.o
$ grep -E 'bn_dh|ffc' test/members_c3.txt
libcrypto-lib-bn_dh.o  libcrypto-lib-ffc_backend.o  libcrypto-lib-ffc_dh.o  libcrypto-lib-ffc_key_generate.o
libcrypto-lib-ffc_key_validate.o  libcrypto-lib-ffc_params_generate.o  libcrypto-lib-ffc_params.o  libcrypto-lib-ffc_params_validate.o
```

(i) The DES core is in every image under bare names with no `des` in them — `set_key`, `ecb_enc`, `ecb3_enc`, `cfb64ede`, `ofb64ede`, `xcbc_enc`, plus `cfb_enc`, `cfb64enc`, `ofb64enc` found later — so DES/TDEA is the family whose files must be named individually. (ii) Three objects are AES and SHA-2 at once (`aesni-sha256-x86_64`, `e_aes_cbc_hmac_sha256`, `cipher_aes_cbc_hmac_sha256_hw`); their `sha1` siblings are AES only. (iii) The look-alikes are numerous: 15 `dsa_*` plus `der_dsa_*`, 16 `ml_dsa_*`, 12 `slh_dsa_*`, five `ecx_*`, `eddsa`, `curve25519`/`curve448`, five `sha1*`, `sha3`/`keccak1600`, three `md5_sha1*`, `sm2_*` — and two traps for lazy patterns: `ecdsa_*` contains both `ec` and `dsa`, `ec_curve` contains `curve`. (iv) Two DH files do not say `dh`: `bn_dh` (the ffdhe primes, spec §3.13) and `ffc_dh` (the named-group table). The leading-token table (`sed 's/^[a-z]*-lib-//; s/[-_].*//'`, top 40) put `cipher` 67, `v3` 51, `rsa` 26, `bn` 26, `e` 20, `a` 19, `ec` 17, `der` 17, `ml` 16, `x509` 15, `dsa` 15, `dh` 15 at the top — most of the 852 is x509/ASN.1/BIO/engine/provider plumbing and out-of-vocabulary algorithms.

## 2. The table's shape (config commit `264fd62`)

Decided before any row was written, and recorded in the comment block above the list:

- **Home:** `generator.toml`, not the script (tables doc v8 §9 — config-driven). A new bare key `member_families`, placed after `families` — above the first `[table]` header, per the TOML note at the top of the file, which now lists it.
- **Row shape:** one rule per row: `match`, a regex tested against a member name as the map prints it (`libcrypto-lib-rsa_ossl.o`), and `families`, the entries of `families` a match implies. Inline tables, as `probes`.
- **Combination:** union — a member gets every family from every row that matches it; there are no exclusion rows. A name is excluded by no pattern reaching it, which anchoring right after the component tag does for free (`ec_` does not reach `ecx_`; `sha256` does not reach `sha1`).
- **Unmatched members:** counted and listed in the row's `.lnr.log`; never a family, never an error.
- **Rule 14** (writer-rules block): on a static row, `linked_not_reachable` is the union of families matched by `member_families` over the map's members, minus the row's truth families, in `families` order; `null` on dynamic rows; unmapped members go to `.lnr.log` and never fail the row.
- **`[linkage.static]` comment corrected:** "the map extraction matches symbols by prefix" → extraction is by archive member name, not by symbol, so the LTO renames do not touch it; C3, C7 and C11 list the same 852 members (T 28 Sept).
- **Guard** (script, §4): every `match` compiles; every family in `families`.

Tested on a scratch copy before the rows existed (T 29 Sept, 20:13–20:16): an unbalanced `(` in a pattern → `config: rule 14: member_families row 0: pattern '^libcrypto-lib-rsa_(' does not compile (missing ), unterminated subpattern at position 19)`, exit 1; a family `"DES3"` → `config: rule 14: member_families row 0: family 'DES3' not in families`, exit 1. Silent on the real config.

A basic (double-quoted) TOML string rejects `\.` as an invalid escape, so the three DES/TDEA rows use literal (single-quoted) strings; caught in review before the first parse.

## 3. The eight rules (T 29 Sept, 20:21–21:33)

Each pattern was run as `grep -E` against `test/members_c3.txt` before it went into the config, with a second grep for the residue — every name mentioning the family that the pattern did not claim — so each row was written against what it claims *and* what it leaves.

| Family | `match` | Names | Residue and ruling |
|---|---|---|---|
| RSA | `^lib(crypto\|default\|common)-lib-(bn_\|der_\|tb_)?rsa` | 41 | First draft (`rsa` prefix only) claimed 36; the residue was five RSA files — `bn_rsa_fips186_4` (RSA prime generation), `der_rsa_gen`/`_key`/`_sig` (RSA DER encoders, the RSA OIDs), `tb_rsa` (engine table) — added via the optional prefix. Residue now empty. |
| SHA-2 | `sha(256\|512\|2_prov)` | 9 | Deliberately unanchored so the three AES hybrids are claimed. Residue 14: five SHA-1, two SHA-3, three MD5-SHA1, two `sha1` hybrids — all correct exclusions — and two glue objects with no hash code of their own: `legacy_sha` (the EVP method tables for SHA-1, SHA-2 and SHA-3 alike) and `cipher_aes_cbc_hmac_sha` (the hybrid ciphers' dispatch). **[rec → accepted]:** `legacy_sha` unmapped, `cipher_aes_cbc_hmac_sha` to AES via the `cipher_aes` prefix; the line is "implementation and provider files map; multi-family EVP glue does not". Neither can change any row's result — `sha256.o` establishes SHA-2 in the same image. |
| AES | `^lib(crypto\|default)-lib-(aes\|aesni\|vpaes\|bsaes\|e_aes\|cipher_aes)` | 34 | Residue empty. Not in the list because they do not say `aes`: the generic mode files `cbc128`, `ccm128`, `cfb128`, `ctr128`, `gcm128`, `ocb128`, `ofb128`, `siv128`, `wrap128`, `xts128`, `xts128gb`, and `ghash-x86_64`. **[rec → accepted]:** unmapped — `cbc128`/`ctr128` serve Camellia, SM4 and ARIA as well, and GHASH is GCM's, not AES's; every image with `aes-x86_64.o` has them too, so no row changes. The C implementation (`aes_core`, `aes_cbc`, `aes_ecb`, `aes_misc`) is absent on the asm builds — replaced by `aes-x86_64.o` — and exists only in the `no-asm` tree; the `aes` prefix already covers it, so the probe rows need nothing, and their member count is expected to differ (§7 item 1). |
| ECC-P256 | `^lib(crypto\|default\|common)-lib-(ec_\|ecp_\|ec2_\|ecdsa_\|ecdh_\|eck_\|tb_eckey\|der_ec_)` | 35 | Anchored prefixes keep `ecx_*` (five), `der_ecx_*`, `eddsa`, `curve25519`/`curve448` and `sm2` out by construction. First draft claimed 33; `tb_eckey` (engine table, the twin of `tb_rsa`) and `eck_prn` added for consistency with RSA; `der_ecdsa_` dropped (no such file — `der_ec_sig` covers it). **Approximation, recorded for the spec:** `ECC-P256` is the vocabulary's only EC entry, so the rule claims OpenSSL's generic EC code, which serves P-384 and P-521 as well; `ecp_nistz256` (and its asm) is the only member that is P-256 by itself. |
| DH | `^lib(crypto\|default)-lib-(dh_\|ffc_\|bn_dh\|tb_dh)` | 24 | Residue: the three `ecdh_*` files only (already ECC-P256). `der_dh` dropped (no such file). **[rec → accepted]:** the seven `ffc_*` files → DH. They are the finite-field parameter layer shared by DH and DSA (`ffc_params_generate` is the FIPS 186-4 generator `dhparam_gen` calls; `ffc_key_generate` is DH keygen; `ffc_dh` resolves `ffdhe2048`); DSA is out of vocabulary, so in this corpus FFC code is reachable only as DH. Without them the DH rule would claim 17 and `dhparam_gen`'s actual work would sit in "unmapped". FFC has no bearing on the EC programs — FFC is arithmetic mod *p* (DH, DSA), ECDSA is elliptic-curve code; the only shared code is generic bignum, deliberately unmapped. |
| DES + TDEA | `'^libcrypto-lib-(des_enc\|set_key)\.o$'` | 2 | The primitive: `des_enc` (the round function and S-boxes — what a constant scanner sees), `set_key` (the key schedule). Linked whenever any DES-family cipher is, so both families. |
| TDEA | `'^lib(crypto\|default)-lib-(ecb3_enc\.o\|cfb64ede\.o\|ofb64ede\.o\|e_des3\.o\|cipher_tdes)'` | 11 | Three-key paths and the default provider's seven `cipher_tdes*`. |
| DES | `'^lib(crypto\|legacy)-lib-(ecb_enc\.o\|cfb_enc\.o\|cfb64enc\.o\|ofb64enc\.o\|xcbc_enc\.o\|e_des\.o\|e_xcbc_d\.o\|cipher_des)'` | 11 | Single-DES modes, DESX (`xcbc_enc`, `e_xcbc_d`, and the legacy `cipher_desx*` — a DES variant, mapped to DES), the legacy provider's `cipher_des*`. The `\.o` terminators are what keep `e_des` off `e_des3` and `ecb_enc` off `ecb3_enc`; `cipher_des` cannot reach `cipher_tdes` because of the `t`. |

The DES/TDEA set is 24 names (2 + 11 + 11), found by `grep -iE 'des|ede|set_key|…'` plus the two `ecb*_enc` files that grep had missed; two noise lines (`provider_predefined`, `v3_attrdesc`) discarded. **Consequence, pre-registered before the run:** the shared core puts `DES` into `tdes_cbc`'s `linked_not_reachable` and `TDEA` into `des_ecb`'s.

All eight together:

```
$ grep -cE '<the eight patterns joined by |>' test/members_c3.txt
164
```

164 mapped of 852 (the per-family counts sum to 167; the three `sha256` hybrids are counted in AES and SHA-2), 688 unmapped by design. Rule 14 silent on the real config; the ordinary dry run unchanged (180 rows, three `ok` lines).

## 4. `corpus/generator.py` (commit `1645200`, `100755`)

Four changes, 39 insertions, 5 deletions. `import re`. `"member_families"` added to `load_config`'s key tuple, so a config without the table is refused rather than mapping nothing. The rule 14 loop at the end of `validate_config` (`re.compile` in a `try`, `fail(14, …)` naming the row index and the pattern or the family). And `linked_not_reachable`: the map parsing is unchanged; after it, the table is compiled from `cfg["member_families"]`, the members are walked in sorted order (a set has no order, and the `.lnr.log` must `diff` cleanly), each name collects the families of every rule whose pattern `search`es it (search, not match — the SHA-2 pattern is unanchored) into a `by_family` dict keyed in `families` order, or goes to `unmapped`; `present` is the families with at least one member; the result is `present` minus `{t["family"] for t in program["truth"]}` — all roles, an `internal` SHA-2 is still reachable. The function returns `(result, text)`, mirroring `functional_check`, and `build_row` writes the text with its `log("lnr", …)` helper: the map may belong to a stripped row's twin, so the log's location comes from the row's own `out`, not from `map_path`. Log shape: `members N`; one line per family in `families` order with its count (zero included); `truth …`; `linked_not_reachable …` (`-` when empty); `unmapped N`; then the unmapped names one per line. The stub's "NEXT Window 3 box" comment is gone.

**Review (sbx, 29 Sept 22:2x).** One draft. Two syntax slips caught before it ran — a tuple comprehension without its inner parentheses, and an unterminated `"member_families` — neither in the committed file. The finished function, verbatim, against three synthetic maps and the eight rows as committed: 0 members, empty truth → `[]`, all counts 0, `unmapped 0`; two members (`rsa_ossl`, `sha256`) against `sha256_digest`'s truth → `['RSA']`; six members (`aesni-sha256-x86_64`, `des_enc`, `e_des3`, `e_des`, `legacy_sha`, `ecx_key`) against `tdes_cbc`'s truth → `['AES', 'SHA-2', 'DES']` with AES 1 / SHA-2 1 / DES 2 / TDEA 2 and `legacy_sha`, `ecx_key` unmapped — union, the shared core, the subtraction and the two rulings all exercised on six names.

## 5. The (T) run (29 Sept, 22:30) — the box closed

Fresh scratch manifest (the generator appends):

```
$ python3 corpus/generator.py --programs sha256_digest negative_nocrypto tdes_cbc des_ecb --configs C3 C4 --manifest test/lnr_c3c4.jsonl; echo "exit=$?"
8 rows selected (8 probe=false, 0 probe=true); full run: False
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
3.5.8-O0__sha256_digest__C3
3.5.8-O0__des_ecb__C3
3.5.8-O0__tdes_cbc__C3
3.5.8-O0__negative_nocrypto__C3
3.5.8-O0__sha256_digest__C4
3.5.8-O0__des_ecb__C4
3.5.8-O0__tdes_cbc__C4
3.5.8-O0__negative_nocrypto__C4
8/8 rows written -> test/lnr_c3c4.jsonl
exit=0
$ python3 corpus/generator.py --programs sha256_digest --configs C7 C8 C11 C12 --manifest test/lnr_c3c4.jsonl; echo "exit=$?"
4 rows selected (4 probe=false, 0 probe=true); full run: False
ok 3.5.8-LTO        libcrypto.a libcrypto.so.3
ok 3.5.8-O2         libcrypto.a libcrypto.so.3
3.5.8-O2__sha256_digest__C7
3.5.8-O2__sha256_digest__C8
3.5.8-LTO__sha256_digest__C11
3.5.8-LTO__sha256_digest__C12
4/4 rows written -> test/lnr_c3c4.jsonl
exit=0
$ grep -o '"linked_not_reachable": \[[^]]*\]' test/lnr_c3c4.jsonl | sort | uniq -c
      2 "linked_not_reachable": []
      6 "linked_not_reachable": ["RSA", "ECC-P256", "DH", "AES", "DES", "TDEA"]
      2 "linked_not_reachable": ["RSA", "ECC-P256", "DH", "AES", "SHA-2", "DES"]
      2 "linked_not_reachable": ["RSA", "ECC-P256", "DH", "AES", "SHA-2", "TDEA"]
$ head -12 corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3.lnr.log
members 852
RSA 41
ECC-P256 35
DH 24
AES 34
SHA-2 9
DES 13
TDEA 13
truth SHA-2
linked_not_reachable RSA ECC-P256 DH AES DES TDEA
unmapped 688
libcommon-lib-ciphercommon.o
$ diff corpus/bin/3.5.8-O0/3.5.8-O0__sha256_digest__C3.lnr.log corpus/bin/3.5.8-LTO/3.5.8-LTO__sha256_digest__C11.lnr.log && echo IDENTICAL
IDENTICAL
```

Twelve rows, every value as pre-registered: the negative `[]` on C3 and C4 (the spec §3.14 form, at last in the list shape the 26 Sept box named); `sha256_digest` the six other families on all six of its static rows — C3, C4, C7, C8, C11, C12 alike — and the C3-vs-C11 `.lnr.log` byte-identical, the box's test case; `tdes_cbc` carrying `DES` and not `TDEA`, `des_ecb` carrying `TDEA` and not `DES`, the shared-core consequence measured; the stripped rows (C4, C8, C12) reading the twin's map and getting the twin's list. The header counts are the step 3 greps' (41 / 35 / 24 / 34 / 9) with DES and TDEA at 13 each (11 own + 2 shared) and 688 unmapped — the sandbox arithmetic. `manifest_row` is otherwise untouched: 23 keys, `linked_not_reachable` now a list of family strings on static rows and `null` on dynamic ones (§7 item 4).

**`linked_not_reachable` box — closed.**

## 6. Corrections

- **27–28 Sept log §5 and the timetable box text — "extraction is symbol-driven".** It is member-driven: the generator reads the `libcrypto.a(…)` member names, never symbols. The claim those passages were making — the count is the same on O0, O2 and LTO — is right, and §1 now says why (one member set). The config comment that made the same error ("matches symbols by prefix") is corrected in `264fd62`.
- **27–28 Sept log §7 item 1 — the example names.** It listed `des_*.o` among the member names to map. There are no such files; the DES core is stored under bare names (`set_key.o`, `ecb_enc.o`, …), which is why DES is the one family written by explicit name (§1, §3).
- **Claude, this chat — the legacy provider.** The step 1 walkthrough expected no `liblegacy-lib-*` members in a program that does not load the legacy provider, and planned a `des_ecb` build to obtain them. Wrong on this build: `enable-legacy` links the provider into the archive and the registry references it (§1). The `des_ecb` build became a confirmation, not a hunt.
- **Claude, this chat — `legacy_sha`.** The first walkthrough had **[rec]** `legacy_sha` → SHA-2 ("it is SHA-2 code among other things"); on seeing that it is EVP method tables with the hash code elsewhere, revised to unmapped and accepted as such **[rec → revised → accepted]** (§3). No document carried the first form.
- **Claude, this chat — step 2b.** The walkthrough folded pattern-anchoring advice into "what one row holds", which made 2b sound like it had a third decision; it has two (`match`, `families`). Cosmetic.
- **27–28 Sept log — hand-off hash.** That log's resume line gave its own commit as `edf3cff`; `origin/master` at the start of this sitting was `44be7ff`, "docs: 27–28 Sept progress log". The commit was evidently re-made before the push; the content is the same file. *(Confirm or amend.)*

## 7. Next

1. **Window 3: 15/15 at C1 and C8** — `python3 corpus/generator.py --configs C1 C8 --manifest test/c1c8.jsonl` (C8 needs C7 in the run: `--configs C1 C7 C8`, 45 rows); rule 13 on fourteen dynamic rows; fourteen `.lnr.log` headers at `members 852` and the negative at 0, or the exception named. Then the five probe rows (`--probes --programs … --configs C3`): expected a different member count (the `no-asm` tree has `aes_core.o` and friends in place of the asm objects), and the same family lists.
2. **Window 4 is three days past its date**: decisions 10 and 11, the findcrypt/kionactf run including the negative probe, the `-DOPENSSL_AES_CONST_TIME` probe or its declination, the instructor answer or escalation, the CCC/NSF skim. The 3 Oct freeze limit is Friday.
3. **Window 7 (timetable, this commit):** the out-of-vocabulary scoring box gains the shared-primitive question — a `DES_sbox` (findcrypt) or `des_enc` hit on a `tdes_cbc` row is a correct TDEA detection or a DES false positive, and the same in reverse on `des_ecb`; the rule must say which before any Table 3a cell.
4. **Tables doc v10 §9** (27–28 Sept §7 item 8, extended): `linked_not_reachable` is a list of family strings, in `families` order, `null` on dynamic rows; the `.lnr.log` is the per-row evidence and is ignored, like the other two logs.
5. **Push** today's five to `origin/master`; footnote 6(a) sync.
6. Carried unchanged: 27–28 Sept §7 items 4 (the LTO `nm` one-liner), 5 (`AES_` cross-check), 7 (shebang; 21 Sept §7 items 4–6; the reads; the QED cryptolib JSON box).

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/generator.toml` | `264fd62`; `member_families` (8 rows), rule 14, `[linkage.static]` note |
| `corpus/generator.py` | `1645200`, `100755`; `re`, rule 14 loop, `linked_not_reachable` rewritten, `.lnr.log` |
| `corpus/programs/CS6727_Program_Sources_Spec.md` | `dd25b3f`; §3.15 |
| `docs/CS6727_Timetable.md` | `eb09702`; 52 open |
| `docs/CS6727_Progress_Log_2026-09-29.md` | this file |
| `corpus/bin/3.5.8-{O0,O2,LTO}/` | 24 (28 Sept) + 2 (`lnr_probe`) + 12 (`lnr_c3c4`, overwriting the 28 Sept `sha256_digest` static rows and their maps) binaries, maps and logs; every static row now has a `.lnr.log`; ignored |
| `test/members_{c3,c7,c11,des_c3,tdes_c3}.txt` | the 852, five copies, identical; ignored |
| `test/lnr_probe.jsonl`, `test/lnr_c3c4.jsonl` | 2- and 12-row scratch manifests; ignored |
| `test/scratch.toml` | the rule-14 breaks; ignored |
| `corpus/lib/openssl-*/` | five frozen trees; hashes verified on every run |
| `apt-mark showhold` | six holds; no apt activity |

## 9. Commit list for this hand-off

- `264fd62` — `corpus: generator.toml — member_families (eight rows and its comment block), rule 14, the corrected [linkage.static] note, member_families added to the top-of-file bare-key list. tomllib parses it`
- `1645200` — `corpus: generator.py — linked_not_reachable as a family list (rule 14), .lnr.log per static row`
- `dd25b3f` — `corpus: programs/CS6727_Program_Sources_Spec.md — §3.15 one member set; family rules; DES/TDEA shared core`
- `eb09702` — `docs: CS6727_Timetable.md` (4 lines: header date, the tick with its evidence, the Window 5 manifest-box shape, the Window 7 extension)
- `docs: 28–29 Sept progress log` (this file)

Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644` (`100755` for the script).
