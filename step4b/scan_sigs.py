#!/usr/bin/env python3

import os
import sys

SIGS = {
    "AES fwd S-box":    "637c777bf26b6fc53001672bfed7ab76",
    "AES inv S-box":    "52096ad53036a538bf40a39e81f3d7fb",
    "AES Te (LE Word)": "c66363a5",
    "SHA-256 K[0..1]":  "982f8a4291443771",
    "SHA-512 K[0]":     "22ae28d7982f8a42",
    "DES SPtrans[0]":   "00080802",
    "P-256 order frag": "bce6faada7179e84",
    "AES Te0 (C order)": "a56363c6",
    "AES Td0 (C order)": "50a7f451",
}

# Convert the hex strings to bytes
SIGB = {name: bytes.fromhex(h) for name, h in SIGS.items()}

def scan(path):
    #Read one file and count how many times each signature occurs.
    with open(path, "rb") as f_hand:
        data = f_hand.read()

    return {name: data.count(sig) for name, sig in SIGB.items()}, len(data)

def matrix(paths):
    # Presence matrix over several binaries, printed as markdown

    names = list(SIGS)
    print("| binary | size | " + " | ".join(names) + " |")
    print("|---|---:|" + "|".join(["---"] * len(names)) + "|")
    for p in paths:
        hits, size = scan(p)
        cells = []
        for n in names:
            if hits[n] == 0:
                cells.append("absent")
            elif hits[n] == 1:
                cells.append("PRESENT")
            else:
                cells.append(f"PRESENT x{hits[n]}")
        print(f"| {os.path.basename(p)} | {size:,} | " + " | ".join(cells) + "|")

def objects(dirs):
    #Per-object attribution: for each signature, which .o files carry it.
    for d in dirs:
        objs = sorted(f for f in os.listdir(d) if f.endswith(".o"))
        carriers = {name: [] for name in SIGS}
        for f in objs:
            hits, _ = scan(os.path.join(d, f))
            for name, count in hits.items():
                if count:
                    carriers[name].append(f if count == 1 else f"{f}(x{count})")
        print(f"\n== {d}  ({len(objs)} objects) ==")
        for name, lst in carriers.items():
            print(f"{name:18s}: " + (", ".join(lst) if lst else "-- nowhere --"))

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    if args[0] == "--objects":
        objects(args[1:])
    else:
        matrix(args)
