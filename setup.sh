#!/usr/bin/env bash
# CS 6727 environment setup — Kali on WSL2
#
# Environment only. The frozen corpus library builds live in
# corpus/build_openssl.sh and are never run from here: this script is
# re-run on the clean-image rebuild (Window 8), which re-analyzes
# hash-verified corpus files and must not rebuild them.
set -e

# --- base system ---
sudo apt update
# PATCH: full-upgrade removed. It violated the freeze discipline (25 Aug):
# re-running this script must never drift the environment. Upgrade manually
# (and deliberately) before corpus freeze; never after.
# PATCH (19 Nov): both installs run with DEBIAN_FRONTEND=noninteractive, so a package that
# would stop to ask a question (keyboard-configuration asks for a keyboard layout) takes its
# default instead. A setup script that waits at a dialog is not reproducible by script alone.
sudo env DEBIAN_FRONTEND=noninteractive apt install -y kali-win-kex tmux git build-essential x11-apps

# PATCH: guarded — was `tee -a`, which appended a duplicate [user] block on
# every run (the wsl.conf warning). Now writes only if absent.
grep -qF "default=$USER" /etc/wsl.conf 2>/dev/null || \
  printf '[user]\ndefault=%s\n' "$USER" | sudo tee -a /etc/wsl.conf

# --- toolchain ---
sudo env DEBIAN_FRONTEND=noninteractive apt install -y openjdk-21-jdk gcc clang make cmake binutils python3 python3-pip python3-venv unzip curl wget
# PATCH (12 Sept): hold list matched to the environment as frozen 8–9 Sept
# (9 Sept log §3; timetable Window 2). Was `gcc clang binutils openjdk-21-jdk`,
# which left gcc-15 and libc6-dev floating on a clean-image rebuild.
# PATCH (19 Nov): the hold no longer stops the script. Kali is a rolling release, so on a
# clean image a held name (gcc-15) may not exist any more; the hold protected the corpus
# builds, and the Window 8 rebuild compiles nothing.
sudo apt-mark hold binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk || echo "note: apt-mark hold not applied in full (see message above)"

# --- Ghidra 12.1 ---
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1_build/ghidra_12.1_PUBLIC_20260513.zip"
mkdir -p ~/tools
cd ~/tools
wget -nc "$GHIDRA_URL"
# PATCH (19 Nov): the download is checked against the hash of the zip the project used
# (versions.txt); a different file stops the script here, before it is unpacked.
GHIDRA_SHA256="aa5cbcbbf48f41ca185fce900e19592f1ade4cd5994eb6e0ede468dac8a6f302"
echo "$GHIDRA_SHA256  ghidra_12.1_PUBLIC_20260513.zip" | sha256sum -c -
unzip -n ghidra_12.1_PUBLIC_*.zip
# PATCH (12 Sept): the MAXMEM sed on support/analyzeHeadless is removed. The
# pipeline is PyGhidra, which launches its own JVM and never reads that file;
# heap is set per run with HeadlessPyGhidraLauncher.add_vmargs("-Xmx4g")
# (11 Sept log §1.1, 4.00 GiB confirmed on three runs).

# PATCH: idempotent .bashrc export — the smoke test needed this set by hand.
GHIDRA_LINE='export GHIDRA_INSTALL_DIR="$HOME/tools/ghidra_12.1_PUBLIC"'
grep -qxF "$GHIDRA_LINE" ~/.bashrc || echo "$GHIDRA_LINE" >> ~/.bashrc

# --- scratch folders and the two baseline rule sets (PATCH 19 Nov) ---
# The harness keeps its Ghidra projects and reads its FIDBs under ~/cs6727-scratch
# (timetable footnote 6(b)); the FIDB files themselves are copied in by hand and
# checked against docs/DETECTOR_FREEZE.md -- they cannot be rebuilt to the same bytes.
SCRATCH="$HOME/cs6727-scratch"
mkdir -p "$SCRATCH/ghidra" "$SCRATCH/fid"

# fetch_pinned URL DIR COMMIT -- clone DIR if it is not there, move it to COMMIT,
# and stop unless it then sits exactly at COMMIT.
fetch_pinned() {
  [ -d "$2/.git" ] || git clone "$1" "$2"        # clone only when the folder is absent
  git -C "$2" checkout --quiet "$3"              # move to the pinned commit
  [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || { echo "STOP: $2 is not at $3"; exit 1; }
}
# The two rule sets at the commits versions.txt records, each rule file checked by hash.
fetch_pinned https://github.com/polymorf/findcrypt-yara.git "$SCRATCH/findcrypt-yara" 044644b9c52ae3e7b2305bac15b0c12c9e31a282
echo "65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886  $SCRATCH/findcrypt-yara/findcrypt3.rules" | sha256sum -c -
fetch_pinned https://github.com/kionactf/crypto-detection.git "$SCRATCH/crypto-detection" 1b1c7bfede7133f097ed823bed64df92f4a4bc96
echo "13187461b448b1c300b4fbcdcab0db08fba08cadeeef8d8bb06c07d60843a652  $SCRATCH/crypto-detection/yararules/rules.yar" | sha256sum -c -

# PATCH: mkdir added — on a clean image ~/cs6727 doesn't exist and set -e
# killed the script here. (On a real rebuild, `git clone` into ~/cs6727
# first; mkdir -p is a no-op in that case.)
mkdir -p ~/cs6727
cd ~/cs6727

# --- Python Environment ---
# PATCH (19 Nov): the venv is built FROM requirements.txt and the file is never rewritten.
# Before, three packages were installed with no version, yara-python was not installed at
# all, and `pip freeze > requirements.txt` replaced the committed pins with the result.
# The harness venv was measured on Python 3.13 (versions.txt). If this image's python3 is
# another version, uv supplies 3.13.12 instead; uv is installed by setup_qed.sh.
PY_MINOR="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
if [ -x .venv/bin/python ]; then
  echo "harness venv already present: .venv"     # a re-run keeps the venv it made
elif [ "$PY_MINOR" = "3.13" ]; then
  python3 -m venv .venv                          # the system Python is the measured one
elif [ -x "$HOME/.local/bin/uv" ]; then
  "$HOME/.local/bin/uv" venv --seed --python 3.13.12 .venv   # --seed puts pip in the venv
else
  echo "STOP: python3 is $PY_MINOR, not 3.13. Run ./setup_qed.sh (it installs uv), then run ./setup.sh again."
  exit 1
fi
source .venv/bin/activate
# Ghidra's own folder is offered as a second source, so pyghidra can come from the Ghidra
# that was just unpacked; every version is fixed by requirements.txt either way.
pip install -f ~/tools/ghidra_12.1_PUBLIC/Ghidra/Features/PyGhidra/pypkg/dist -r requirements.txt
# The script proves its own result: what is installed must equal the pin file, line for line.
pip freeze | diff - requirements.txt || { echo "STOP: the harness venv differs from requirements.txt (lines above)"; exit 1; }

# --- Versions ---
# PATCH (19 Nov): the read-out goes to a scratch file, not to versions.txt. The repo's
# versions.txt is a hand-kept record; this block used to replace it with these eight lines.
VERSIONS_OUT="$SCRATCH/versions.rebuild.txt"
cat /etc/os-release | grep PRETTY_NAME  > "$VERSIONS_OUT"
uname -r                                >> "$VERSIONS_OUT"
gcc --version | head -1                 >> "$VERSIONS_OUT"
clang --version | head -1               >> "$VERSIONS_OUT"
java -version 2>&1 | head -1            >> "$VERSIONS_OUT"
# PATCH: glibc and Python recorded — every corpus binary links glibc, so
# its version is part of the build provenance.
ldd --version | head -1                 >> "$VERSIONS_OUT"
python3 --version                       >> "$VERSIONS_OUT"
echo "ghidra 12.1_PUBLIC"               >> "$VERSIONS_OUT"
echo "setup.sh finished; versions read-out in $VERSIONS_OUT"   # the last line a clean run prints
