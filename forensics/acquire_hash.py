#!/usr/bin/env python3
# forensics/acquire_hash.py
# Calcul d'empreinte SHA-256 avant/après analyse d'une preuve forensique.
# Usage : python3 acquire_hash.py <fichier> [--output rapport_hashes.txt]
# NE JAMAIS calculer sur l'original avant d'avoir fait la copie de travail.
import hashlib, sys, argparse, datetime

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser(description="Empreinte SHA-256 preuve forensique")
    ap.add_argument("file", help="Chemin du fichier à hasher")
    ap.add_argument("--output", default="hashes-forensique.txt", help="Fichier de rapport")
    args = ap.parse_args()

    ts = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = sha256_file(args.file)

    line = f"{args.file}\t{digest}\t{ts}\tSHA-256"
    print(line)
    with open(args.output, "a", encoding="utf-8") as out:
        out.write(line + "\n")
    print(f"Empreinte ajoutée dans {args.output}")

if __name__ == "__main__":
    main()
