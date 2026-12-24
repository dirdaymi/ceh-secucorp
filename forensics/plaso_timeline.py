#!/usr/bin/env python3
# forensics/plaso_timeline.py
# Génération d'une timeline unifiée avec Plaso (log2timeline) + psort.
# Usage : python3 plaso_timeline.py --source <image_disque> --out timeline.plaso --csv timeline.csv
# Toutes les heures en UTC.
import argparse, subprocess, os

def run(cmd):
    print(f"[CMD] {' '.join(cmd)}")
    subprocess.run(cmd)

def main():
    ap = argparse.ArgumentParser(description="Plaso - Timeline unifiée (UTC)")
    ap.add_argument("--source", required=True, help="Image disque (copie _WORK .raw/.vmdk)")
    ap.add_argument("--out", default="timeline.plaso", help="Fichier plaso intermédiaire")
    ap.add_argument("--csv", default="timeline_utc.csv", help="CSV de sortie")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.csv) or ".", exist_ok=True)

    # 1. log2timeline
    run(["log2timeline.py", "--quiet", args.out, args.source])
    # 2. psort -> CSV avec ISO 8601 UTC
    run(["psort.py", "-o", "LATEST", "-w", args.csv, "--date_format", "ISO_8601", args.out])

    print(f"[OK] Timeline CSV : {args.csv}")
    print("[A_COMPLETER_APRES_CAPTURE] Vérifier que toutes les heures sont en UTC (source précisée).")

if __name__ == "__main__":
    main()
