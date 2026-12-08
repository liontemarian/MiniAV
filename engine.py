#!/usr/bin/env python3
"""
MiniAV - motor de detectie (fara interfata grafica)
===================================================
Separat de GUI ca sa poata fi testat si reutilizat.

Detecteaza pe mai multe niveluri si intoarce un SCOR de suspiciune
(0-100) plus motivele, in loc de simplu da/nu:

  1. Semnaturi   : hash SHA256 cunoscut  -> amenintare confirmata (100)
                   pattern string cunoscut -> foarte probabil      (85)
  2. Heuristici  : entropie mare (packed/criptat)
                   anomalii in structura PE (Windows .exe/.dll)
                   string-uri suspecte (powershell -enc, run keys, etc.)
  3. Baseline    : fisier NOU sau MODIFICAT fata de starea "known-good"
                   -> pentru PC-ul tau, asta e cel mai puternic semnal

Nimic nu e sters sau mutat aici. Motorul doar RAPORTEAZA. Deciziile
(permit / carantina / sterg) le ia utilizatorul din interfata.
"""

import os
import json
import math
import hashlib
from pathlib import Path
from dataclasses import dataclass, field, asdict

CHUNK = 1024 * 1024
MAX_STRING_SCAN = 50 * 1024 * 1024

# Praguri scor
SCORE_SUSPICIOUS = 40   # peste atat = merita atentie
SCORE_HIGH = 70         # peste atat = foarte probabil malitios

# Caracteristici de sectiune PE
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# String-uri care apar des in scripturi/malware (indicii slabe, scor mic)
SUSPICIOUS_STRINGS = [
    (b"powershell", 8, "foloseste PowerShell"),
    (b"-enc", 12, "PowerShell encoded (-enc)"),
    (b"FromBase64String", 12, "decodare Base64 in cod"),
    (b"CurrentVersion\\Run", 15, "persistenta prin Run key"),
    (b"schtasks", 10, "creeaza scheduled task"),
    (b"VirtualAlloc", 10, "alocare memorie executabila"),
    (b"WriteProcessMemory", 15, "injectare in alt proces"),
    (b"CreateRemoteThread", 15, "thread in alt proces (injection)"),
    (b"cmd.exe /c", 8, "lanseaza cmd"),
    (b"bitsadmin", 10, "download prin bitsadmin"),
    (b"certutil", 8, "download/decode prin certutil"),
]


@dataclass
class Detection:
    path: str
    sha256: str = ""
    size: int = 0
    score: int = 0
    level: str = "clean"          # clean / suspicious / high
    threat: str = ""              # nume daca e match pe semnatura
    reasons: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------------------
# Utilitare
# ---------------------------------------------------------------------------
def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data):
    """Entropie Shannon 0..8. ~8 = aleator/criptat/packed."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    n = len(data)
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


# ---------------------------------------------------------------------------
# Semnaturi
# ---------------------------------------------------------------------------
def load_signatures(sig_dir):
    hashes, strings = {}, []
    sig_dir = Path(sig_dir)
    sig_dir.mkdir(exist_ok=True, parents=True)
    for f in sig_dir.glob("*.json"):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        for h, name in data.get("hashes", {}).items():
            hashes[h.lower()] = name
        for s in data.get("strings", []):
            pat = bytes.fromhex(s["hex"].replace(" ", "")) if "hex" in s \
                else s["text"].encode("utf-8", "ignore")
            strings.append((s.get("name", "Unknown"), pat))
    return hashes, strings


def scan_strings(path, strings, size):
    hits = []
    if not strings or size > MAX_STRING_SCAN:
        return hits
    max_pat = max(len(p) for _, p in strings)
    overlap = max_pat - 1
    with open(path, "rb") as fp:
        tail = b""
        for chunk in iter(lambda: fp.read(CHUNK), b""):
            window = tail + chunk
            for name, pat in strings:
                if pat in window:
                    hits.append(name)
            tail = window[-overlap:] if overlap > 0 else b""
    return list(dict.fromkeys(hits))


# ---------------------------------------------------------------------------
# Heuristici: analiza PE (manuala, fara dependinte externe)
# ---------------------------------------------------------------------------
def analyze_pe(path):
    """Returneaza (reasons, bonus_score) pentru un fisier PE Windows.
    Parseaza manual header-ele ca sa nu depinda de 'pefile'."""
    reasons, score = [], 0
    try:
        with open(path, "rb") as fp:
            data = fp.read()
    except OSError:
        return reasons, score
    if len(data) < 64 or data[:2] != b"MZ":
        return reasons, score  # nu e executabil Windows

    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return reasons, score

    coff = e_lfanew + 4
    num_sections = int.from_bytes(data[coff + 2:coff + 4], "little")
    size_opt = int.from_bytes(data[coff + 16:coff + 18], "little")
    opt = coff + 20
    magic = int.from_bytes(data[opt:opt + 2], "little")
    entry_rva = int.from_bytes(data[opt + 16:opt + 20], "little")

    sec_table = opt + size_opt
    entry_in_exec_section = False
    for i in range(num_sections):
        base = sec_table + i * 40
        if base + 40 > len(data):
            break
        name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", "ignore")
        vsize = int.from_bytes(data[base + 8:base + 12], "little")
        vaddr = int.from_bytes(data[base + 12:base + 16], "little")
        raw_size = int.from_bytes(data[base + 16:base + 20], "little")
        raw_ptr = int.from_bytes(data[base + 20:base + 24], "little")
        chars = int.from_bytes(data[base + 36:base + 40], "little")

        # sectiune scrisa SI executabila = clasic pentru cod self-modifying/packed
        if (chars & IMAGE_SCN_MEM_EXECUTE) and (chars & IMAGE_SCN_MEM_WRITE):
            reasons.append(f"sectiune '{name}' writable + executabila")
            score += 25

        # entropie pe datele brute ale sectiunii
        if raw_size and raw_ptr + raw_size <= len(data):
            ent = shannon_entropy(data[raw_ptr:raw_ptr + raw_size])
            if ent > 7.2:
                reasons.append(f"sectiune '{name}' entropie {ent:.2f} (packed/criptat?)")
                score += 15

        # entry point in aceasta sectiune?
        if vaddr <= entry_rva < vaddr + max(vsize, raw_size):
            if (chars & IMAGE_SCN_MEM_EXECUTE) == 0:
                reasons.append(f"entry point in sectiune ne-executabila '{name}'")
                score += 20
            entry_in_exec_section = True

    if num_sections and not entry_in_exec_section:
        reasons.append("entry point in afara oricarei sectiuni (suspect)")
        score += 20

    return reasons, min(score, 60)


def analyze_strings_heuristic(path, size):
    reasons, score = [], 0
    if size > MAX_STRING_SCAN:
        return reasons, score
    try:
        with open(path, "rb") as fp:
            data = fp.read(min(size, MAX_STRING_SCAN))
    except OSError:
        return reasons, score
    low = data.lower()
    for pat, pts, desc in SUSPICIOUS_STRINGS:
        if pat.lower() in low:
            reasons.append(desc)
            score += pts
    return reasons, min(score, 45)


# ---------------------------------------------------------------------------
# Baseline (known-good) - cel mai puternic pentru o singura masina
# ---------------------------------------------------------------------------
def load_baseline(path):
    p = Path(path)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {}


def save_baseline(path, baseline):
    Path(path).write_text(json.dumps(baseline, indent=0, ensure_ascii=False),
                          encoding="utf-8")


# ---------------------------------------------------------------------------
# Scanare unui fisier -> Detection
# ---------------------------------------------------------------------------
def scan_file(path, hashes, strings, allowlist=None, baseline=None):
    allowlist = allowlist or set()
    try:
        size = os.path.getsize(path)
        digest = sha256_of(path)
    except (OSError, PermissionError):
        return None

    det = Detection(path=str(path), sha256=digest, size=size)

    # Permis explicit de utilizator -> curat, oprim aici
    if digest in allowlist:
        det.level = "clean"
        det.reasons.append("permis de tine (allowlist)")
        return det

    # 1. Semnaturi (cel mai sigur)
    if digest in hashes:
        det.score = 100
        det.level = "high"
        det.threat = hashes[digest]
        det.reasons.append(f"hash cunoscut: {hashes[digest]}")
        return det

    str_sig = scan_strings(path, strings, size)
    if str_sig:
        det.score = max(det.score, 85)
        det.threat = ", ".join(str_sig)
        det.reasons.append(f"pattern cunoscut: {det.threat}")

    # 2. Heuristici
    pe_reasons, pe_score = analyze_pe(path)
    det.reasons += pe_reasons
    det.score += pe_score

    sh_reasons, sh_score = analyze_strings_heuristic(path, size)
    det.reasons += sh_reasons
    det.score += sh_score

    # 3. Baseline: nou sau modificat?
    if baseline is not None:
        known = baseline.get(str(path))
        if known is None:
            det.reasons.append("fisier NOU (nu era in baseline-ul curat)")
            det.score += 15
        elif known != digest:
            det.reasons.append("fisier MODIFICAT fata de baseline")
            det.score += 35

    det.score = min(det.score, 100)
    if det.score >= SCORE_HIGH:
        det.level = "high"
    elif det.score >= SCORE_SUSPICIOUS:
        det.level = "suspicious"
    else:
        det.level = "clean"
    return det


def iter_files(target, skip_dirs=()):
    target = Path(target)
    if target.is_file():
        yield target
        return
    skip = {Path(s).resolve() for s in skip_dirs}
    for p in target.rglob("*"):
        if not p.is_file():
            continue
        if any(s in p.resolve().parents for s in skip):
            continue
        yield p


def build_baseline(target):
    """Hash-uieste tot sub 'target' ca stare curata de referinta."""
    base = {}
    for f in iter_files(target):
        try:
            base[str(f)] = sha256_of(f)
        except (OSError, PermissionError):
            pass
    return base


# ---------------------------------------------------------------------------
# Cautare online despre o amenintare
# ---------------------------------------------------------------------------
def virustotal_urls(sha256, threat=""):
    """Linkuri pentru investigare manuala (nu necesita cheie)."""
    import urllib.parse
    urls = {
        "VirusTotal": f"https://www.virustotal.com/gui/file/{sha256}",
    }
    q = threat or sha256
    urls["Google"] = "https://www.google.com/search?q=" + urllib.parse.quote(q + " malware")
    return urls


def virustotal_lookup(sha256, api_key, timeout=15):
    """Interogheaza API-ul public VirusTotal v3 cu urllib (fara 'requests').
    Returneaza dict cu rezumatul verdictelor, sau {'error': ...}."""
    import urllib.request
    import urllib.error
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False, "note": "necunoscut la VirusTotal"}
        return {"error": f"HTTP {e.code}"}
    except Exception as e:
        return {"error": str(e)}

    attr = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    names = attr.get("names", [])[:3]
    label = attr.get("popular_threat_classification", {}).get("suggested_threat_label", "")
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "label": label,
        "names": names,
    }
