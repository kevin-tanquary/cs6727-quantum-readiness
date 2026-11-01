# Detector freeze — 31 October 2026

Frozen at 0468c3a (ruling 52). The detector is detector/channels.py, detector/profile.toml,
detector/signatures.toml, the three FIDBs, and the analysis set-up in detector/harness.py.

detector/channels.py    sha256 aa22688a3e9e310a80d53b9fcaf34a5a6f7e6a981fe5268705b42333591d83ae (0468c3a)
detector/profile.toml   sha256 ddc791e2da66718bd78249457f3b0ca79a2f5348b5654e7d7fae74479ade7acb (74874bc)
detector/signatures.toml sha256 05def39f14ac4216d7c92c76a16a92d3450b44193bee3e97b8c94593367302cb (b672d88)
detector/harness.py     sha256 b15581f0dec66f125b75847d971050e33042b1d4e6f72a4fb871651830751bef (12e49db)
openssl-3.5.8-O0.fidb   sha256 c5afe1cae65734d24a82c634d0cd9ce39a21c1bef76a417b6877a22149574840 (versions.txt)
openssl-3.5.8-O2.fidb   sha256 efefc661a4bf19a3ce34beb5c4e11017dc154c550dba455a9f71a94838878bef (versions.txt)
openssl-3.5.8-LTO.fidb  sha256 a84f75023bd30f2818db436c38339d0e7c317d5ffce3119c06009b425f6739cc (versions.txt)

Measured under: Ghidra 12.1, pyghidra==3.1.0 (open_program; ruling 49), Always Apply FID Labels on,
one FIDB per level attached per row. Development split: 185 rows at 6c923d1, one tool_version;
claim-identical under 0468c3a (refactor acceptance, 31 Oct log).

From this commit the harness admits the sixty held-out rows (split=heldout). They are run
exactly once (Window 7 box); the run date goes in the log.

Frozen: the four files above, the FIDBs, and in harness.py everything that shapes the program
the channels read (FIDB attach, the FID option, analyzeAll, the image-base handling). Free:
harness bookkeeping and output, the extract/resume machinery, the QED and findcrypt drivers,
results metadata, and the analysis script -- every scoring rule lives there, never in a row.

A fix during the held-out run is allowed only if it is claim-neutral on the development split:
the 185 rows re-extracted from the cached projects and byte-identical in `detected` to 6c923d1's,
the diff and the reason in the log. A fix that changes a development row is a detector change:
the held-out result stands as run, and the fix is future work.

A later library slice (mbedTLS, wolfSSL) is a new corpus and a new freeze, not a change here.
