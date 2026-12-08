#!/usr/bin/env python3
"""
MiniAV - protectie in timp real (user-mode, fara dependinte)
============================================================
Doua componente, ambele ruleaza in thread-uri separate si nu blocheaza
interfata:

  FolderWatcher : urmareste foldere (ex: Downloads, Temp). In momentul in
                  care un fisier NOU aterizeaza si s-a terminat de scris,
                  cheama un callback (= scaneaza-l imediat). Asta prinde
                  descarcarile INAINTE sa le rulezi tu.

  ProcessMonitor: la fiecare ~1s intreaba Windows ce procese ruleaza
                  (prin PowerShell / Get-CimInstance, care vine cu Windows).
                  Pentru fiecare proces NOU cheama un callback cu calea lui.
                  Daca verdictul e "rau", GUI-ul poate cere kill_process().

Totul e user-mode: detecteaza si reactioneaza (omoara + carantina). Nu e
un driver kernel, deci NU poate interzice executia inainte de prima
instructiune. Pentru fisiere descarcate-apoi-rulate manual (cazul tipic)
e suficient, pentru ca le prinde cat sunt pe disc, inainte de rulare.
"""

import os
import json
import time
import threading
import subprocess
from pathlib import Path


# ---------------------------------------------------------------------------
# Watcher pe foldere (polling, zero dependinte)
# ---------------------------------------------------------------------------
class FolderWatcher(threading.Thread):
    def __init__(self, folders, on_new_file, interval=1.5, log=None):
        super().__init__(daemon=True)
        self.folders = [Path(f) for f in folders]
        self.on_new_file = on_new_file
        self.interval = interval
        self.log = log or (lambda msg: None)
        self._stop = threading.Event()
        # path -> (size, mtime) la ultima verificare
        self._seen = {}
        # path -> size vazut data trecuta (ca sa stim cand s-a stabilizat)
        self._pending = {}

    def stop(self):
        self._stop.set()

    def _snapshot(self):
        cur = {}
        for folder in self.folders:
            if not folder.exists():
                continue
            try:
                for p in folder.rglob("*"):
                    if p.is_file():
                        try:
                            st = p.stat()
                            cur[str(p)] = (st.st_size, st.st_mtime)
                        except OSError:
                            pass
            except OSError:
                pass
        return cur

    def prime(self):
        """Inregistreaza ce exista deja ca sa nu declansam pe fisiere vechi."""
        self._seen = self._snapshot()

    def run(self):
        self.log(f"[watcher] pornit pe: {', '.join(str(f) for f in self.folders)}")
        if not self._seen:
            self.prime()
        while not self._stop.is_set():
            cur = self._snapshot()
            for path, meta in cur.items():
                old = self._seen.get(path)
                if old == meta:
                    continue  # neschimbat
                # fisier nou sau modificat: asteptam sa se stabilizeze
                # (sa nu scanam un download inca in curs)
                prev_size = self._pending.get(path)
                if prev_size is not None and prev_size == meta[0]:
                    # dimensiunea nu s-a mai schimbat intre doua cicluri => gata
                    self._pending.pop(path, None)
                    self._seen[path] = meta
                    self.log(f"[watcher] fisier nou/stabil: {path}")
                    try:
                        self.on_new_file(path)
                    except Exception as e:
                        self.log(f"[watcher] eroare callback: {e}")
                else:
                    self._pending[path] = meta[0]
            # curata pending-urile care au disparut
            for gone in [p for p in self._pending if p not in cur]:
                self._pending.pop(gone, None)
            # actualizeaza seen pentru fisierele disparute
            for gone in [p for p in list(self._seen) if p not in cur]:
                self._seen.pop(gone, None)
            self._stop.wait(self.interval)
        self.log("[watcher] oprit")


# ---------------------------------------------------------------------------
# Monitor de procese (prin PowerShell, zero dependinte pip)
# ---------------------------------------------------------------------------
_PS_CMD = (
    "Get-CimInstance Win32_Process | "
    "Select-Object ProcessId,Name,ExecutablePath | "
    "ConvertTo-Json -Compress"
)


def list_processes():
    """Returneaza [{'pid':int,'name':str,'path':str|None}]. Windows only."""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_CMD],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    if out.returncode != 0 or not out.stdout.strip():
        return []
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    res = []
    for p in data:
        res.append({
            "pid": p.get("ProcessId"),
            "name": p.get("Name") or "",
            "path": p.get("ExecutablePath"),
        })
    return res


def kill_process(pid):
    """Omoara procesul + copiii lui. Returneaza True daca a mers."""
    try:
        out = subprocess.run(
            ["taskkill", "/PID", str(pid), "/F", "/T"],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return out.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


class ProcessMonitor(threading.Thread):
    def __init__(self, on_new_process, interval=1.0, log=None):
        super().__init__(daemon=True)
        self.on_new_process = on_new_process
        self.interval = interval
        self.log = log or (lambda msg: None)
        self._stop = threading.Event()
        self._known = set()

    def stop(self):
        self._stop.set()

    def run(self):
        self.log("[procmon] pornit")
        # prima trecere: inregistram ce ruleaza deja, fara sa declansam
        for p in list_processes():
            if p["pid"] is not None:
                self._known.add(p["pid"])
        while not self._stop.is_set():
            for p in list_processes():
                pid = p["pid"]
                if pid is None or pid in self._known:
                    continue
                self._known.add(pid)
                if p["path"]:  # ignoram procesele de sistem fara cale
                    try:
                        self.on_new_process(pid, p["name"], p["path"])
                    except Exception as e:
                        self.log(f"[procmon] eroare callback: {e}")
            self._stop.wait(self.interval)
        self.log("[procmon] oprit")
