#!/usr/bin/env python3
"""
MiniAV - scanner antivirus pe semnaturi (v1)
=============================================
Detectie pe baza de:
  1. Hash SHA256   -> match exact pe fisiere malitioase cunoscute
  2. Pattern string -> secvente de bytes care apar in malware (ex: EICAR)

NU face nimic distructiv: fisierele gasite sunt MUTATE in carantina,
nu sterse. Carantina pastreaza un log ca sa poti restaura.

Rulare:
    python miniav.py scan C:\\cale\\de\\scanat
    python miniav.py scan C:\\Users\\YOUR_USER\\Downloads --quarantine
    python miniav.py restore <nume_fisier_din_carantina>

Testare: creeaza fisierul EICAR standard si scaneaza-l:
    python miniav.py maketest
"""

import os
import sys
import json
import time
import shutil
import hashlib
import argparse
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
SIG_DIR = BASE / "signatures"
QUARANTINE = BASE / "quarantine"
QLOG = QUARANTINE / "_quarantine_log.json"

# Nu scana fisiere uriase intreg - citeste in bucati
CHUNK = 1024 * 1024  # 1 MB
MAX_STRING_SCAN = 20 * 1024 * 1024  # 20 MB: peste atat, doar hash


# ---------------------------------------------------------------------------
# Semnaturi
# ---------------------------------------------------------------------------
def load_signatures():
    """Incarca semnaturile din signatures/*.json.

    Format fisier semnatura:
    {
      "hashes": { "<sha256>": "Nume.Amenintare" },
      "strings": [ { "name": "...", "hex": "..."  } or
                   { "name": "...", "text": "..." } ]
    }
    """
    hashes = {}
    strings = []
    SIG_DIR.mkdir(exist_ok=True)
    for f in SIG_DIR.glob("*.json"):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"[!] Semnatura invalida {f.name}: {e}")
            continue
        for h, name in data.get("hashes", {}).items():
            hashes[h.lower()] = name
        for s in data.get("strings", []):
            if "hex" in s:
                pattern = bytes.fromhex(s["hex"].replace(" ", ""))
            else:
                pattern = s["text"].encode("utf-8", "ignore")
            strings.append((s.get("name", "Unknown"), pattern))
    return hashes, strings


# ---------------------------------------------------------------------------
# Scanare
# ---------------------------------------------------------------------------
def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_strings(path, strings, filesize):
    """Cauta pattern-uri in fisier. Citeste in bucati suprapuse ca sa
    nu rateze un pattern care cade exact la granita dintre doua bucati."""
    hits = []
    if not strings or filesize > MAX_STRING_SCAN:
        return hits
    max_pat = max(len(p) for _, p in strings)
    overlap = max_pat - 1
    with open(path, "rb") as fp:
        tail = b""
        while True:
            chunk = fp.read(CHUNK)
            if not chunk:
                break
            window = tail + chunk
            for name, pat in strings:
                if pat in window:
                    hits.append(name)
            tail = window[-overlap:] if overlap > 0 else b""
    return list(dict.fromkeys(hits))  # unic, pastreaza ordinea


def scan_file(path, hashes, strings):
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    try:
        digest = sha256_of(path)
    except (OSError, PermissionError):
        return None

    if digest in hashes:
        return {"type": "hash", "threat": hashes[digest], "sha256": digest}

    str_hits = scan_strings(path, strings, size)
    if str_hits:
        return {"type": "string", "threat": ", ".join(str_hits), "sha256": digest}
    return None


# ---------------------------------------------------------------------------
# Carantina
# ---------------------------------------------------------------------------
def quarantine_file(path, detection):
    QUARANTINE.mkdir(exist_ok=True)
    log = []
    if QLOG.exists():
        log = json.loads(QLOG.read_text(encoding="utf-8"))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    qname = f"{stamp}_{Path(path).name}.quar"
    dest = QUARANTINE / qname
    shutil.move(str(path), str(dest))
    entry = {
        "quarantined_as": qname,
        "original_path": str(path),
        "detection": detection,
        "time": datetime.now().isoformat(timespec="seconds"),
    }
    log.append(entry)
    QLOG.write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
    return dest


def restore_file(qname):
    if not QLOG.exists():
        print("[!] Carantina goala.")
        return
    log = json.loads(QLOG.read_text(encoding="utf-8"))
    for entry in log:
        if entry["quarantined_as"] == qname:
            src = QUARANTINE / qname
            dst = entry["original_path"]
            shutil.move(str(src), dst)
            log.remove(entry)
            QLOG.write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[+] Restaurat la {dst}")
            return
    print(f"[!] Nu gasesc {qname} in carantina.")


# ---------------------------------------------------------------------------
# Comenzi
# ---------------------------------------------------------------------------
def cmd_scan(target, do_quarantine):
    hashes, strings = load_signatures()
    print(f"[*] Semnaturi: {len(hashes)} hash-uri, {len(strings)} pattern-uri")
    print(f"[*] Scanez: {target}\n")

    target = Path(target)
    files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]

    scanned = 0
    found = []
    t0 = time.time()
    for f in files:
        # nu te scana pe tine insuti / carantina
        if QUARANTINE in f.parents or f == Path(__file__).resolve():
            continue
        scanned += 1
        det = scan_file(f, hashes, strings)
        if det:
            found.append((f, det))
            print(f"[!] AMENINTARE: {f}")
            print(f"      -> {det['threat']}  ({det['type']})")
            if do_quarantine:
                dest = quarantine_file(f, det)
                print(f"      -> mutat in carantina: {dest.name}")
            print()

    dt = time.time() - t0
    print("-" * 60)
    print(f"[*] Gata. {scanned} fisiere in {dt:.1f}s. Gasite: {len(found)}.")
    if found and not do_quarantine:
        print("    (ruleaza din nou cu --quarantine ca sa le izolezi)")


def cmd_maketest():
    """Scrie fisierul de test EICAR standard (inofensiv)."""
    # String-ul EICAR, construit din bucati ca sa nu-l flag-uiasca
    # antivirusul tau real cat timp il scrii pe disc.
    eicar = (
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}" +
        "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    out = BASE / "eicar_test.txt"
    out.write_text(eicar, encoding="ascii")
    print(f"[+] Fisier de test creat: {out}")
    print("    Scaneaza-l:  python miniav.py scan " + str(out))


def main():
    ap = argparse.ArgumentParser(description="MiniAV - scanner pe semnaturi")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scaneaza un fisier sau folder")
    s.add_argument("target")
    s.add_argument("--quarantine", action="store_true", help="muta amenintarile in carantina")

    r = sub.add_parser("restore", help="restaureaza din carantina")
    r.add_argument("name", help="numele fisierului .quar")

    sub.add_parser("maketest", help="creeaza fisierul de test EICAR")

    args = ap.parse_args()
    if args.cmd == "scan":
        cmd_scan(args.target, args.quarantine)
    elif args.cmd == "restore":
        restore_file(args.name)
    elif args.cmd == "maketest":
        cmd_maketest()


if __name__ == "__main__":
    main()
