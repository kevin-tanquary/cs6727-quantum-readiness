#!/usr/bin/env bash
# CS 6727 environment setup — Kali on WSL2
set -e

sudo apt update
sudo apt full-upgrade -y
sudo apt install -y kali-win-kex tmux git build-essential x11-apps

printf '[user]\ndefault=%s\n' "$USER" | sudo tee -a /etc/wsl.conf

cat /etc/os-release | grep PRETTY_NAME  > versions.txt
uname -r                                >> versions.txt
gcc --version | head -1                 >> versions.txt
