# CS 6727 Progress Log — 1 October 2026, evening (Window 5: the corpus freeze; 245 rows; held-out dynamic rows byte-identical to dev; sealed)

Covers the chat of Thu 1 Oct 19:23 – ~21:35 local, continuing from the 30 Sept – 1 Oct log's resume line ("Continue Window 4: remaining items, then the Window 5 freeze run"). Pre-flight and the scope ruling (§0); the 60-row held-out scratch pass that de-risked the run (§1); the run itself (§2); the manifest checks (§3); the sha256 manifest and the finding it produced — the duplicate-hash set is 34 groups, not six pairs, because a dynamic binary carries no library version (§4); the seal (§5). Window 4's scope box closed under its escalation clause; Window 5 closed in full — six boxes, the snapshot in this log's second form (§10) — and moved to the closed appendix; two Window 6 boxes added: open boxes **46 → 41**. No library builds, no `apt`, nothing under `corpus/` changes from `06d4c93` on (timetable footnote 3). **Provenance:** every command in this log was run by you on Kali and pasted; Claude proposed each command and read the output. `test/manifest_check.py` is yours, written from a draft Claude showed. `corpus/FREEZE.md` is yours. The timetable was produced by Claude as a file from your `66e9ae0` copy, each change listed in the chat section by section, and reviewed by you before commit; this log likewise. Prepared with Claude (Anthropic), claude.ai chat interface.

**Provenance convention.** (T) = tested on the real WSL2 Kali environment. (V) = web-verified. (sbx) = executed in Claude's sandbox container. **[rec]** = Claude recommendation not yet ruled on. **[rec → accepted]** / **[rec → reversed]** / **[rec → declined]** / **[rec → revised]** = ruled on in the chat.

**To resume in a new chat:** upload this log, the repo copies of `CS6727_Timetable.md` (this log's second-form commit), `corpus/generator.toml` (`264fd62`), `corpus/generator.py` (`1645200`), `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` (v11, `76858e1`), `detector/signatures.toml` (`b672d88`) and `versions.txt` (`a7c50cc`). Then state **"Continue Window 6: FID channel design, the heldout harness assert, tables doc v12"** (§7). Repo state at hand-off: `origin/master` was at `2f2399c` when this sitting began — everything through the 30 Sept – 1 Oct log is pushed; this sitting adds `9144053`, `06d4c93`, `a92e0ba`, `e9afef5` (this log's first form, the head inside snapshot 6) and the second-form commit (§9), to be pushed after it.

---

## 0. Pre-flight and the scope ruling (T 1 Oct, 19:23 – 19:40)

- Push confirmed; `git status --short` empty; HEAD `2f2399c` = `origin/master`.
- **Scope — ruled.** No instructor answer by the freeze. Proceeding single-library, which is the limitation the proposal and tables doc §1 already state; the escalation is this entry. A second library — mbedTLS or wolfSSL, tables doc §4.1 — is attempted only if the project runs ahead of schedule. One refinement to the "detector is library-agnostic" assumption behind that: the four *channels* are agnostic, the *data* each channel reads is per-library (`signatures.toml` rows, `member_families`, the banner regex, a FIDB built from that library), which is why the tables doc says a second library is config plus corpus. Nothing hardcodes OpenSSL in detector logic — a Window 6 watch item, not a box. Window 4 box closed (`a92e0ba`).
- `df -h $HOME` → `/dev/sdd 1007G 13G 944G 2%`.
- `corpus/manifest.jsonl` did not exist (the writer appends; a stale file would have meant duplicate rows).
- The dry run settled the invocation the 30 Sept – 1 Oct log §7 item 2 left open. `generator.py` is stdlib-only (`tomllib`, 3.11+), so the venv is irrelevant — any Python 3.13 works; only the QED venv (3.10) would fail:

```
$ python3 corpus/generator.py --split all --probes --dry-run
245 rows selected (240 probe=false, 5 probe=true); full run: True
ok 3.3.1-O2         libcrypto.a libcrypto.so.3
ok 3.5.8-LTO        libcrypto.a libcrypto.so.3
ok 3.5.8-O0         libcrypto.a libcrypto.so.3
ok 3.5.8-O0-noasm   libcrypto.a libcrypto.so.3
ok 3.5.8-O2         libcrypto.a libcrypto.so.3
  3.5.8-O0__rsa_sign_pss__C1
  … 240 more
```

`full run: True` is what makes rule 11 apply at the end; `--split all --probes` with no `--programs`/`--configs` is the only invocation that yields it.

## 1. Held-out scratch pass — the run's one unknown (T 1 Oct, ~19:40 – 19:43) [rec → accepted]

The 29 Sept run was `--split dev`; no program had ever been linked against `3.3.1-O2` through the generator's line, the rule-13 `ldd` assert, or the FIPS 186-4 `dhparam_gen`. A failure found inside the full run would have cost the whole run again, so sixty rows went through first, into a scratch manifest (ignored `test/`, footnote 6(g)); running the functional checks is not "looking" — the don't-look rule is about detection results, and none exist yet.

```
$ python3 corpus/generator.py --split heldout --manifest test/heldout_scratch.jsonl 2>&1 | tee test/heldout_scratch.txt
  …
60/60 rows written -> test/heldout_scratch.jsonl
$ grep -c FAIL test/heldout_scratch.txt
0
$ head -9 corpus/bin/3.3.1-O2/3.3.1-O2__sha256_digest__C7.lnr.log
members 790
RSA 38
ECC-P256 35
DH 24
AES 32
SHA-2 9
DES 13
TDEA 13
truth SHA-2
$ python3 -c "… print(r[0]['binary_id'],r[0]['prog_opt'],r[0]['lib_opt'])"
3.3.1-O2__rsa_sign_pss__C1 O0 O2
```

Three facts for the record. 60/60 first time, so the fifteen sources are provider-era-API clean on 3.3.1 as on 3.5.8 (Table 6's identical columns, now at the link line). **3.3.1 links 790 members at C7** — RSA 38 and AES 32 against 3.5.8's 41 and 34; ECC-P256, DH, SHA-2, DES, TDEA identical at 35 / 24 / 9 / 13 / 13 — a version difference in the archive, same family-list shape; not a regression, and worth this sentence so nobody reads the 852 → 790 drop as one. The C1 waiver row came out `O0` / `O2`. The scratch binaries landed in `corpus/bin/3.3.1-O2/` and were overwritten by §2.

## 2. The run (T 1 Oct, ~19:51 – 19:58)

```
$ rm -f corpus/manifest.jsonl
$ date; python3 corpus/generator.py --split all --probes --manifest corpus/manifest.jsonl 2>&1 | tee test/freeze_run.txt; date
  …
245/245 rows written -> corpus/manifest.jsonl
rule 11: 240 probe=false, 5 probe=true — ok
Thu Oct  1 07:58:45 PM MST 2026
$ grep -c FAIL test/freeze_run.txt
0
```

About seven minutes end to end (the opening stamp is the first line of `test/freeze_run.txt`); Claude's estimate was 20–45 minutes on the assumption the fifteen C11 LTO links would dominate, and they did not. 240 + 5, every functional check passed on the first pass, rule 11 satisfied on the one invocation it applies to. That is the Window 5 corpus box, closed on the two pasted lines (footnote 6(f)). `corpus/manifest.jsonl` committed `9144053`.

## 3. The manifest (T 1 Oct, 20:08 – 20:22)

`test/manifest_check.py` (yours, from Claude's draft; ignored) over the committed file:

```
$ python3 manifest_check.py
rows 245
unique_ids 245
probe false/true 240 5
fields missing 0
static lnr not list 0
dynamic lnr not null 0
negative static lnr nonempty 0
probe rows wrong 0
heldout C1 rows 15
other rows prog!=lib 0
image_base set 1
{"binary_id": "3.3.1-O2__rsa_sign_pss__C1", "program": "rsa_sign_pss", "split": "heldout", "config": "C1", "library_build_id": "3.3.1-O2", "library_version": "3.3.1", "lib_opt": "O2", "prog_opt": "O0", "lto": false, "asm": true, "linkage": "dynamic", "stripped": false, "strip_of": null, "probe": false, "image_base": "0x100000", "sha256": "f20c0b971bf45bbcb91c9e9ed9aa235477366f1bad4a7928d57e5a3e45cca5a2", "size_bytes": 17824, "functional_check": "pass", "providers": ["default"], "truth": [{"family": "RSA", "role": "sign", "params": {"modulus_bits": 2048}}, {"family": "SHA-2", "role": "internal", "params": {"variant": "SHA-256"}}], "linked_not_reachable": null, "source_sha256": "c55f6dc46684f23403a4f61926bc0d363bcc5e0ab64afd12542f87b0e6061622", "build_command": "gcc -O0 -Wall -I corpus/lib/openssl-3.3.1-O2/include -o corpus/bin/3.3.1-O2/3.3.1-O2__rsa_sign_pss__C1 corpus/programs/rsa_sign_pss.c corpus/lib/openssl-3.3.1-O2/libcrypto.so.3 -lpthread -ldl"}
```

Every line at its expected value: the Window 5 manifest box, and the held-out half of the Window 3 schema box (the pasted C1 row with `prog_opt: O0` / `lib_opt: O2`; all fifteen so; every other row `prog_opt == lib_opt`). The row also shows what the writer emits that the tables doc §9 example does not (`strip_of`, `providers`, `source_sha256`, `build_command`) and what it does not emit that the example does (`target`, `build_flags`, `path`) — the 30 Sept – 1 Oct log §7 item 5, now in the tables doc v12 box.

## 4. The sha256 manifest, and the duplicate set (T 1 Oct, 20:28)

```
$ python3 -c "… print path per manifest row …" | xargs sha256sum > corpus/SHA256SUMS
$ wc -l corpus/SHA256SUMS
245 corpus/SHA256SUMS
$ python3 - <<'EOF'   # mismatch vs the writer's rule-9 field; groups of equal hashes
…
EOF
mismatch 0
2 3.5.8-O0__rsa_sign_pss__C1 3.3.1-O2__rsa_sign_pss__C1
  … 13 more C1 pairs, one per OpenSSL program …
3 3.5.8-O0__negative_nocrypto__C1 3.5.8-O0__negative_nocrypto__C3 3.3.1-O2__negative_nocrypto__C1
2 3.5.8-O0__negative_nocrypto__C2 3.5.8-O0__negative_nocrypto__C4
2 3.5.8-O2__rsa_sign_pss__C5 3.3.1-O2__rsa_sign_pss__C5
  … 13 more C5 pairs …
4 3.5.8-O2__negative_nocrypto__C5 3.5.8-O2__negative_nocrypto__C7 3.3.1-O2__negative_nocrypto__C5 3.3.1-O2__negative_nocrypto__C7
3 3.5.8-O2__negative_nocrypto__C6 3.5.8-O2__negative_nocrypto__C8 3.3.1-O2__negative_nocrypto__C8
2 3.5.8-LTO__negative_nocrypto__C9 3.5.8-LTO__negative_nocrypto__C11
2 3.5.8-LTO__negative_nocrypto__C10 3.5.8-LTO__negative_nocrypto__C12
```

Independent `sha256sum` agrees with the writer on all 245: the hash manifest is sound and is what the Window 8 rebuild checks (`sha256sum -c corpus/SHA256SUMS`). Committed `9144053` with the manifest.

**The duplicate set is 34 groups, not the six negative pairs the box predicted.** Two kinds:

1. **Every held-out dynamic row is byte-identical to its dev twin** — all fourteen OpenSSL programs at C1 (`3.3.1-O2__X__C1` = `3.5.8-O0__X__C1`) and at C5 (= `3.5.8-O2__X__C5`), 28 pairs. The reason is the 27 Sept loader finding taken to its end: a dynamic link records `NEEDED libcrypto.so.3` — never the path, never the version — and the program is the same source at the same `-O` under the same gcc, with 3.3.1's and 3.5.8's headers producing the same code for these fifteen programs. Nothing in a dynamic binary says which libcrypto was on the link line. (The version-node references would show the same thing — `objdump -p … | grep -E 'NEEDED|OPENSSL_'` identical on both sides of a pair — proposed, not run; the equal hashes are the proof.)
2. **The negative's groups are 2–4 wide**, its 3.3.1 rows joining its 3.5.8 ones: no libcrypto in the image, so the version was never in play. The six pairs the box named are inside these groups.

No static OpenSSL row repeats, 3.3.1 C7/C8 included — consistent with 790 ≠ 852 members.

**What it means.** For any tool that reads only the file — QED, findcrypt, the own detector — held-out C1 and C5 *are* dev C1 and C5, and Table 7's dynamic cells will equal Table 1's by construction. The held-out test of what the split exists for, FID version-specificity, lives in C7/C8, where the library pages are in the image; that was always the rationale. The "QED comparability" purpose of the held-out dynamic rows now rests on which library the loader finds at analysis time, which matters only if QED (or angr under it) loads the shared object — the Window 6 QED-mode box, extended; if it does, the harness pins the library with `LD_LIBRARY_PATH` as writer rule 13 does and records what resolved. It is also a clean sentence for the report: *a dynamically linked binary carries no evidence of its library version*, part of why the dynamic regime is the easy one (Window 8 evaluation box, extended).

**Ruling: freeze as built [rec → accepted].** The generator did what the config says; the collision is a property of dynamic linking, not a build fault. Dropping held-out C1/C5 would move every 240-count assertion, the timetable and the tables doc on freeze night for thirty binaries that cost nothing and now carry a result. Recorded three places: the Window 5 box's correction (§6; timetable `a92e0ba`), the tables doc v12 box (Window 6), the QED-mode box.

## 5. The seal, and the freeze date (T 1 Oct, 21:11 – 21:17)

```
$ chmod -R a-rwx corpus/bin/3.3.1-O2
chmod: cannot read directory 'corpus/bin/3.3.1-O2': Permission denied
$ ls -ld corpus/bin/3.3.1-O2
d--------- 2 … 20480 Oct  1 19:58 corpus/bin/3.3.1-O2
$ ls corpus/bin/3.3.1-O2 2>&1 | head -1
ls: cannot open directory 'corpus/bin/3.3.1-O2': Permission denied
```

`chmod -R` removed the directory's own bits first and could not descend, so the sixty files keep their modes but cannot be reached through a `d---------` directory — same effect. Unseal is `chmod u+rwx corpus/bin/3.3.1-O2`, after the Window 6 detector-freeze box. This is the recorded mechanism and it is weak on a single-user box, as the box text allows ("or equivalent"); the mechanism that actually stops a detector run is a harness assert on `split == heldout` until a detector-freeze marker exists — a new Window 6 box. The functional checks and `.lnr.log` headers seen on these rows (§1, §3) are build evidence, not detection results. The `wsl --export` reads the sealed directory regardless (§7).

`corpus/FREEZE.md` (`06d4c93`): date, generator at `2f2399c`, invocation, 240 + 5, both manifests, the seal, footnote 3. The first commit of it (`c0c3331`) carried an empty file — `0 insertions`, blob `e69de29b…` — caught on the `git show --stat` and amended in place before push (§6).

## 6. Corrections

- **Timetable Window 5 sha256 box, "the negative's six duplicate hash pairs are expected"** — understated: 34 groups (§4). The six are inside them; the 28 cross-version dynamic pairs were not foreseen. Corrected in the box's closure note (`a92e0ba`); the tables doc §5 sentence goes in v12.
- **30 Sept – 1 Oct log §7 item 2, "the exact invocation to be settled before it runs"** — settled §0: `--split all --probes`, nothing filtered, is the full run.
- **Claude, this chat — the snapshot.** Proposed `tar czf` of `corpus/bin` to `$HOME/cs6727-scratch/` as the post-freeze snapshot. Wrong: the convention since snapshot 1 is a `wsl --export` of the whole Kali distro from PowerShell to `C:\wsl-snapshots\kali-NN-<milestone>.tar`, taken *after* commit and push, with filename, bytes, timestamp and the head hash inside the image recorded in the log and the hash never in the filename (11 Sept log §9; 14 Sept log §5: `kali-05-libs.tar`, 11,739,299,840 bytes, repo at `0f4d6bd`). Found by searching the past chats at your request; withdrawn before anything was tarred. Snapshot 6 is `kali-06-corpus.tar` (§7).
- **Claude, this chat — the run-time estimate.** 20–45 minutes, on the assumption that fifteen LTO links over `libcrypto.a` would dominate; actual about seven. The 60-row scratch pass had already shown ~4 s a row and the LTO premium did not materialize. Harmless, recorded so the next estimate starts from the measured number.
- **Claude, this chat — `corpus/FREEZE.md` commit sequence.** The first commit went in empty (`c0c3331`); amended to `06d4c93` with the content, before push, so the hash the timetable cites is the amended one. The tell was `0 insertions(+)` and the empty blob id; `git show --stat HEAD` after every document commit is cheap.
- **Claude, this chat — `chmod -R a-rwx`** proposed as recursive; it sealed the directory and stopped there (§5). Effect as intended, mechanism recorded as it actually is.
- **Claude, this chat — minor.** Proposed `df -h $HOME` without saying what it was or where to run it; asked and answered. Proposed the manifest-check as a heredoc, then as a file at no stated path — it is `test/manifest_check.py`, ignored, same standing as `sig_grid.py` and `yara_run.py`, promotable to `corpus/` if the Window 8 rebuild re-runs it.

## 7. Next

1. ~~**Push** `9144053`, `06d4c93`, `a92e0ba`, this log (§9). Then **snapshot 6**, the snapshot 1–5 sequence: on Kali, `git status -sb` clean and not ahead, `git log --oneline -1` for the hash, Ghidra and every Kali shell closed; in PowerShell, `wsl --terminate kali-linux`, `wsl --export kali-linux C:\wsl-snapshots\kali-06-corpus.tar`, `Get-Item C:\wsl-snapshots\kali-06-corpus.tar | Select-Object Name, Length, LastWriteTime`; expect `kali-05-libs.tar`'s 11,739,299,840 bytes plus `corpus/bin/` — much smaller means an incomplete export, delete and rerun; `wsl -d kali-linux` to restart. The head hash inside is this log's commit. Then this log's **second form** — the snapshot line here, the Window 5 snapshot box ticked, the header count 42 → 41 — and, because that closes Window 5, its six boxes move in full to `docs/CS6727_Timetable_Closed.md` §B in the same commit, leaving the one-line summary (footnote 6(i)); nothing in Window 5 is still open, so nothing is re-listed. One commit, push.~~ *done — §10; Window 5 closed.*
2. **Window 4, remaining:** the CCC/NSF skim (arXiv 1909.07353) — a skim, slips harmlessly.
3. **Window 3, remaining:** QED cryptolib JSON lookup; ML-QED-Lite skim; Näther; Hasan.
4. **Window 6, first boxes:** the FID channel design (before any FIDB); the `split == heldout` harness assert (before any harness run); tables doc v12 (Table 7/§6 held-out-dynamic note, the 34-group set, 790, the §9 example row); the QED shared-object question (before the first QED run on a held-out row). The harness carries findcrypt as `tool: findcrypt-yara` (30 Sept – 1 Oct log §2.2); kionactf stays a related-work comparison unless you rule otherwise (that log §7 item 5, still open).
5. **Open, yours to rule, no box:** whether `test/manifest_check.py` is promoted to `corpus/` for the Window 8 rebuild.
6. Carried unchanged: 30 Sept – 1 Oct log §7 items 5–7.

## 8. Files on disk at hand-off

| Path | State |
|---|---|
| `corpus/manifest.jsonl` | `9144053`; 245 rows, 240 + 5 |
| `corpus/SHA256SUMS` | `9144053`; 245 lines, manifest order |
| `corpus/FREEZE.md` | `06d4c93` (amended from `c0c3331`) |
| `docs/CS6727_Timetable.md` | this log's second-form commit; 41 open; Window 5 closed, one-line summary |
| `docs/CS6727_Timetable_Closed.md` | same commit; §B gains Window 5's six boxes in full, text as of `a92e0ba` plus the snapshot tick |
| `docs/CS6727_Progress_Log_2026-10-01-freeze.md` | this file, second form (`e9afef5` is the first) |
| `corpus/bin/` | ignored; 245 binaries + maps + logs; `3.3.1-O2/` sealed `d---------` |
| `corpus/generator.toml`, `corpus/generator.py` | unchanged, `264fd62` / `1645200` |
| `docs/CS6727_QuantumReadiness_Empty_Results_Tables.md` | v11, `76858e1`; v12 is a Window 6 box |
| `detector/signatures.toml`, `versions.txt` | unchanged, `b672d88` / `a7c50cc` |
| `test/manifest_check.py`, `test/freeze_run.txt`, `test/heldout_scratch.jsonl`, `test/heldout_scratch.txt` | the instruments and outputs; ignored |
| `apt-mark showhold` | six holds, unchanged since the 1 Oct re-run |

## 9. Commit list for this hand-off

- `9144053` — `corpus: freeze run — manifest.jsonl (240 + 5) and SHA256SUMS (245)`
- `06d4c93` — `corpus: FREEZE.md — corpus frozen 1 Oct 2026 at 2f2399c` (amended from `c0c3331`, which carried the file empty; never pushed)
- `a92e0ba` — `docs: CS6727_Timetable.md` (Window 5 five boxes ticked; Window 3 schema box held-out half; Window 4 scope box; Window 6 heldout assert and tables doc v12 boxes added, QED-mode box extended; Window 8 clean-image and evaluation boxes extended; 46 → 42)
- `e9afef5` — `docs: 1 Oct freeze log` (this file, first form; pushed `2f2399c..e9afef5`; the head inside snapshot 6)
- `docs: 1 Oct freeze log — snapshot 6; timetable; Window 5 closed` (this file, second form: header count, resume line, §7 item 1, §8, this list, §10; with `docs/CS6727_Timetable.md` — snapshot box ticked, Window 5 reduced to its summary line — and `docs/CS6727_Timetable_Closed.md` §B)
- then `git push`

Order was evidence before the document that cites it: the two manifests, the freeze file, the timetable, the log; then the export, which needed the log's hash; then the documents that cite the export. Before each: `git status --short` before and after staging; `git grep --cached -n -E '/home/[A-Za-z]'` — the two accepted lines only; `git ls-files -s <file>` → `100644`; and now `git show --stat HEAD` after the commit.

## 10. Snapshot 6 — closed (T 1 Oct, 21:42)

- **File:** `C:\wsl-snapshots\kali-06-corpus.tar`, **12,725,647,360 bytes** (~11.85 GiB), exported **1 Oct 2026 21:42:10** local, after `e9afef5` was pushed and before this second form. Closes the Window 5 snapshot box, and with it Window 5.
- **Repo inside the image:** `~/cs6727` at **`e9afef5`** (`origin/master`, clean tree, `## master...origin/master`).
- **Image state:** the frozen corpus — `corpus/bin/` with 245 binaries, their maps and logs, `corpus/bin/3.3.1-O2/` sealed `d---------` (the export reads it regardless); `corpus/manifest.jsonl`, `corpus/SHA256SUMS`, `corpus/FREEZE.md`; the five frozen library builds; the harness venv with `yara-python` 4.5.4; the two rule-set clones under `$HOME/cs6727-scratch/`; `apt` frozen 8 Sept, six holds; no detector, no FIDB from the corpus, no `results.jsonl`. Size against `kali-05-libs.tar` (11,739,299,840): +986,347,520 bytes, which is `corpus/bin/`.
- This is the rollback point for Window 6: a detector or harness change that damages a corpus file is answered by `sha256sum -c corpus/SHA256SUMS` first and this image second.
