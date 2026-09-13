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
sudo apt install -y kali-win-kex tmux git build-essential x11-apps

# PATCH: guarded — was `tee -a`, which appended a duplicate [user] block on
# every run (the wsl.conf warning). Now writes only if absent.
grep -qF "default=$USER" /etc/wsl.conf 2>/dev/null || \
  printf '[user]\ndefault=%s\n' "$USER" | sudo tee -a /etc/wsl.conf

# --- toolchain ---
sudo apt install -y openjdk-21-jdk gcc clang make cmake binutils python3 python3-pip python3-venv unzip curl wget
# PATCH (12 Sept): hold list matched to the environment as frozen 8–9 Sept
# (9 Sept log §3; timetable Window 2). Was `gcc clang binutils openjdk-21-jdk`,
# which left gcc-15 and libc6-dev floating on a clean-image rebuild.
sudo apt-mark hold binutils clang gcc gcc-15 libc6-dev openjdk-21-jdk

# --- Ghidra 12.1 ---
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1_build/ghidra_12.1_PUBLIC_20260513.zip"
mkdir -p ~/tools
cd ~/tools
wget -nc "$GHIDRA_URL"
unzip -n ghidra_12.1_PUBLIC_*.zip
# PATCH (12 Sept): the MAXMEM sed on support/analyzeHeadless is removed. The
# pipeline is PyGhidra, which launches its own JVM and never reads that file;
# heap is set per run with HeadlessPyGhidraLauncher.add_vmargs("-Xmx4g")
# (11 Sept log §1.1, 4.00 GiB confirmed on three runs).

# PATCH: idempotent .bashrc export — the smoke test needed this set by hand.
GHIDRA_LINE='export GHIDRA_INSTALL_DIR="$HOME/tools/ghidra_12.1_PUBLIC"'
grep -qxF "$GHIDRA_LINE" ~/.bashrc || echo "$GHIDRA_LINE" >> ~/.bashrc

# PATCH: mkdir added — on a clean image ~/cs6727 doesn't exist and set -e
# killed the script here. (On a real rebuild, `git clone` into ~/cs6727
# first; mkdir -p is a no-op in that case.)
mkdir -p ~/cs6727
cd ~/cs6727

# --- Python Environment ---
python3 -m venv .venv
source .venv/bin/activate
pip install pyelftools pandas jsonschema
pip install --no-index -f ~/tools/ghidra_12.1_PUBLIC/Ghidra/Features/PyGhidra/pypkg/dist pyghidra
pip freeze > requirements.txt

# --- Versions ---
cat /etc/os-release | grep PRETTY_NAME  > versions.txt
uname -r                                >> versions.txt
gcc --version | head -1                 >> versions.txt
clang --version | head -1               >> versions.txt
java -version 2>&1 | head -1            >> versions.txt
# PATCH: glibc and Python recorded — every corpus binary links glibc, so
# its version is part of the build provenance.
ldd --version | head -1                 >> versions.txt
python3 --version                       >> versions.txt
echo "ghidra 12.1_PUBLIC"               >> versions.txt
