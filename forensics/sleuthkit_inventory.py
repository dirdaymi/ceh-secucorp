#!/usr/bin/env python3
# forensics/sleuthkit_inventory.py
# Inventaire rapide avec The Sleuth Kit (fls, mmls, fsstat) sur une copie disque.
# Usage : python3 sleuthkit_inventory.py --image <fichier.raw> --out rapport_tsk.txt
import argparse, subprocess, os

def run(cmd):
    print(f"[CMD] {' '.join(cmd)}")
    subprocess.run(cmd)

def main():
    ap = argparse.ArgumentParser(description="The Sleuth Kit - Inventaire disque")
    ap.add_argument("--image", required=True, help="Image disque (copie _WORK)")
    ap.add_argument("--out", default="tsk_inventory.txt", help="Rapport de sortie")
    args = ap.parse_args()

    with open(args.out, "w", encoding="utf-8") as r:
        r.write("=== THE SLEUTH KIT - INVENTAIRE DISQUE ===\n\n")
        run(["fsstat", args.image])
        run(["mmls", args.image])
        run(["fls", "-r", args.image])

    print(f"[OK] Rapport TSK : {args.out}")
    print("[A_COMPLETER_APRES_CAPTURE] Insérer MFT, fichiers supprimés, timelines dans le rapport L1 (§6.3/6.4).")

if __name__ == "__main__":
    main()
