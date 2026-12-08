#!/usr/bin/env python3
"""
MiniAV - interfata grafica
==========================
Leaga motorul de detectie (engine.py) si protectia real-time (watcher.py)
intr-o aplicatie Tkinter. Ruleaza pe Windows cu Python standard, fara
pachete externe.

Pornire:
    python gui.py          (cu consola)
    pythonw gui.py         (fara fereastra de consola)

Principiu de baza: TU decizi. Aplicatia detecteaza si iti arata de ce
crede ca ceva e periculos; actiunea (Permit / Carantina / Sterg / Caut
online) o alegi tu. Poti seta si auto-carantina pentru amenintarile
confirmate (scor 100), dar implicit nu se atinge nimic fara tine.
"""

import os
import sys
import json
import queue
import shutil
import threading
import webbrowser
from pathlib import Path
from datetime import datetime

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

import engine
import watcher

BASE = Path(__file__).resolve().parent
SIG_DIR = BASE / "signatures"
QUARANTINE = BASE / "quarantine"
QLOG = QUARANTINE / "_quarantine_log.json"
CONFIG = BASE / "config.json"
BASELINE_FILE = BASE / "baseline.json"

DEFAULT_CONFIG = {
    "watched_folders": [],
    "vt_api_key": "",
    "auto_quarantine_confirmed": False,   # auto doar pe scor 100
    "allowlist": [],                      # hash-uri permise de user
    "use_baseline_in_scan": True,
}

LEVEL_COLOR = {"clean": "#1a7f37", "suspicious": "#b35900", "high": "#cf222e"}
LEVEL_RO = {"clean": "curat", "suspicious": "suspect", "high": "periculos"}


# ---------------------------------------------------------------------------
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG.exists():
        try:
            cfg.update(json.loads(CONFIG.read_text(encoding="utf-8")))
        except Exception:
            pass
    return cfg


def save_config(cfg):
    CONFIG.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def default_watch_folders():
    home = Path.home()
    cands = [home / "Downloads", home / "Desktop",
             Path(os.environ.get("TEMP", home / "AppData/Local/Temp"))]
    return [str(c) for c in cands if c.exists()]


# ---------------------------------------------------------------------------
class MiniAV(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MiniAV — antivirus personal")
        self.geometry("980x640")
        self.minsize(820, 540)

        self.cfg = load_config()
        if not self.cfg["watched_folders"]:
            self.cfg["watched_folders"] = default_watch_folders()
            save_config(self.cfg)

        self.hashes, self.strings = engine.load_signatures(SIG_DIR)
        self.allowlist = set(self.cfg["allowlist"])
        self.baseline = engine.load_baseline(BASELINE_FILE) if BASELINE_FILE.exists() else None

        # coada de evenimente din thread-uri -> main loop
        self.events = queue.Queue()
        self.folder_watcher = None
        self.proc_monitor = None
        self.scan_thread = None
        self.scan_stop = threading.Event()

        self._build_ui()
        self.after(150, self._drain_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---- UI ---------------------------------------------------------------
    def _build_ui(self):
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_scan = ttk.Frame(nb)
        self.tab_rt = ttk.Frame(nb)
        self.tab_quar = ttk.Frame(nb)
        self.tab_base = ttk.Frame(nb)
        self.tab_set = ttk.Frame(nb)
        nb.add(self.tab_scan, text="  Scanare  ")
        nb.add(self.tab_rt, text="  Protecție real-time  ")
        nb.add(self.tab_quar, text="  Carantină  ")
        nb.add(self.tab_base, text="  Baseline  ")
        nb.add(self.tab_set, text="  Setări  ")
        self._build_scan_tab()
        self._build_rt_tab()
        self._build_quar_tab()
        self._build_base_tab()
        self._build_settings_tab()

        self.status = tk.StringVar(value="Gata.")
        ttk.Label(self, textvariable=self.status, relief="sunken",
                  anchor="w").pack(fill="x", side="bottom")

    def _build_scan_tab(self):
        top = ttk.Frame(self.tab_scan)
        top.pack(fill="x", padx=8, pady=8)
        self.scan_path = tk.StringVar(value=str(Path.home() / "Downloads"))
        ttk.Entry(top, textvariable=self.scan_path).pack(side="left", fill="x",
                                                         expand=True)
        ttk.Button(top, text="Alege folder…",
                   command=self._pick_scan_folder).pack(side="left", padx=4)
        ttk.Button(top, text="Alege fișier…",
                   command=self._pick_scan_file).pack(side="left")
        self.btn_scan = ttk.Button(top, text="Scanează", command=self._start_scan)
        self.btn_scan.pack(side="left", padx=4)
        self.btn_stop = ttk.Button(top, text="Stop", command=self._stop_scan,
                                   state="disabled")
        self.btn_stop.pack(side="left")

        self.progress = ttk.Progressbar(self.tab_scan, mode="determinate")
        self.progress.pack(fill="x", padx=8)

        mid = ttk.Frame(self.tab_scan)
        mid.pack(fill="both", expand=True, padx=8, pady=8)

        cols = ("nivel", "scor", "amenintare", "fisier")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=12)
        for c, w in zip(cols, (90, 60, 220, 460)):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        sb.pack(side="left", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<<TreeviewSelect>>", self._on_select_detection)
        for lvl, col in LEVEL_COLOR.items():
            self.tree.tag_configure(lvl, foreground=col)

        self.detections = {}  # iid -> Detection

        det = ttk.LabelFrame(self.tab_scan, text="Detalii & decizie")
        det.pack(fill="x", padx=8, pady=(0, 8))
        self.detail_txt = scrolledtext.ScrolledText(det, height=6, wrap="word")
        self.detail_txt.pack(fill="x", padx=6, pady=6)
        btns = ttk.Frame(det)
        btns.pack(fill="x", padx=6, pady=(0, 6))
        ttk.Button(btns, text="Permit (allowlist)",
                   command=lambda: self._decide("allow")).pack(side="left")
        ttk.Button(btns, text="Carantină",
                   command=lambda: self._decide("quarantine")).pack(side="left", padx=4)
        ttk.Button(btns, text="Șterg definitiv",
                   command=lambda: self._decide("delete")).pack(side="left")
        ttk.Button(btns, text="Caută online",
                   command=self._lookup_online).pack(side="left", padx=4)

    def _build_rt_tab(self):
        f = self.tab_rt
        top = ttk.Frame(f)
        top.pack(fill="x", padx=8, pady=8)
        self.rt_on = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Activează protecția real-time",
                        variable=self.rt_on,
                        command=self._toggle_realtime).pack(side="left")
        ttk.Label(top, text="   (watcher pe foldere + monitor procese)").pack(side="left")
        ttk.Label(f, text="Foldere urmărite (le editezi în Setări):").pack(
            anchor="w", padx=8)
        self.rt_folders_lbl = tk.StringVar()
        ttk.Label(f, textvariable=self.rt_folders_lbl, foreground="#555").pack(
            anchor="w", padx=16)
        self._refresh_rt_folders()
        ttk.Label(f, text="Jurnal:").pack(anchor="w", padx=8, pady=(8, 0))
        self.rt_log = scrolledtext.ScrolledText(f, height=20, wrap="word",
                                                state="disabled")
        self.rt_log.pack(fill="both", expand=True, padx=8, pady=8)

    def _build_quar_tab(self):
        f = self.tab_quar
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=8, pady=8)
        ttk.Button(bar, text="Reîmprospătează",
                   command=self._refresh_quarantine).pack(side="left")
        ttk.Button(bar, text="Restaurează selecția",
                   command=self._restore_selected).pack(side="left", padx=4)
        ttk.Button(bar, text="Șterge definitiv selecția",
                   command=self._delete_quarantined).pack(side="left")
        cols = ("data", "amenintare", "original")
        self.qtree = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (150, 220, 520)):
            self.qtree.heading(c, text=c.capitalize())
            self.qtree.column(c, width=w, anchor="w")
        self.qtree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self._refresh_quarantine()

    def _build_base_tab(self):
        f = self.tab_base
        txt = ("Baseline = „starea curată” a calculatorului tău. Hash-uiești acum,\n"
               "cât sistemul e curat, folderele importante. De atunci, orice fișier\n"
               "NOU sau MODIFICAT față de baseline primește scor în plus la scanare —\n"
               "exact avantajul pe care un antivirus comercial nu-l are pe mașina ta.")
        ttk.Label(f, text=txt, justify="left").pack(anchor="w", padx=8, pady=8)
        bar = ttk.Frame(f)
        bar.pack(fill="x", padx=8)
        ttk.Button(bar, text="Construiește baseline dintr-un folder…",
                   command=self._build_baseline).pack(side="left")
        self.base_info = tk.StringVar()
        ttk.Label(f, textvariable=self.base_info, foreground="#555").pack(
            anchor="w", padx=8, pady=8)
        self._refresh_base_info()

    def _build_settings_tab(self):
        f = self.tab_set
        # VirusTotal
        vt = ttk.LabelFrame(f, text="VirusTotal (opțional)")
        vt.pack(fill="x", padx=8, pady=8)
        ttk.Label(vt, text="Cheie API (gratuită pe virustotal.com):").pack(
            anchor="w", padx=6, pady=(6, 0))
        self.vt_key = tk.StringVar(value=self.cfg["vt_api_key"])
        ttk.Entry(vt, textvariable=self.vt_key, show="•").pack(
            fill="x", padx=6, pady=6)

        # politica
        pol = ttk.LabelFrame(f, text="Politică")
        pol.pack(fill="x", padx=8, pady=8)
        self.auto_q = tk.BooleanVar(value=self.cfg["auto_quarantine_confirmed"])
        ttk.Checkbutton(pol, text="Auto-carantină DOAR pentru amenințări confirmate "
                        "(scor 100). Restul mă întreabă pe mine.",
                        variable=self.auto_q).pack(anchor="w", padx=6, pady=4)
        self.use_base = tk.BooleanVar(value=self.cfg["use_baseline_in_scan"])
        ttk.Checkbutton(pol, text="Folosește baseline-ul la scanare",
                        variable=self.use_base).pack(anchor="w", padx=6, pady=4)

        # foldere urmarite
        fo = ttk.LabelFrame(f, text="Foldere urmărite real-time")
        fo.pack(fill="both", expand=True, padx=8, pady=8)
        self.folders_list = tk.Listbox(fo, height=6)
        self.folders_list.pack(fill="both", expand=True, side="left", padx=6, pady=6)
        for d in self.cfg["watched_folders"]:
            self.folders_list.insert("end", d)
        fb = ttk.Frame(fo)
        fb.pack(side="left", fill="y", padx=6)
        ttk.Button(fb, text="Adaugă…", command=self._add_folder).pack(fill="x")
        ttk.Button(fb, text="Scoate", command=self._remove_folder).pack(fill="x", pady=4)

        ttk.Button(f, text="Salvează setările",
                   command=self._save_settings).pack(anchor="e", padx=8, pady=8)

    # ---- actiuni scanare --------------------------------------------------
    def _pick_scan_folder(self):
        d = filedialog.askdirectory()
        if d:
            self.scan_path.set(d)

    def _pick_scan_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.scan_path.set(p)

    def _start_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            return
        target = self.scan_path.get().strip()
        if not target or not Path(target).exists():
            messagebox.showwarning("MiniAV", "Calea nu există.")
            return
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.detections.clear()
        self.scan_stop.clear()
        self.btn_scan.config(state="disabled")
        self.btn_stop.config(state="normal")
        base = self.baseline if self.use_base.get() else None
        self.scan_thread = threading.Thread(
            target=self._scan_worker, args=(target, base), daemon=True)
        self.scan_thread.start()

    def _stop_scan(self):
        self.scan_stop.set()

    def _scan_worker(self, target, base):
        files = list(engine.iter_files(target, skip_dirs=[QUARANTINE, BASE]))
        total = len(files) or 1
        for i, f in enumerate(files):
            if self.scan_stop.is_set():
                break
            det = engine.scan_file(f, self.hashes, self.strings,
                                   self.allowlist, base)
            self.events.put(("progress", (i + 1, total)))
            if det and det.level != "clean":
                self.events.put(("detection", det))
        self.events.put(("scan_done", None))

    # ---- protectie real-time ---------------------------------------------
    def _toggle_realtime(self):
        if self.rt_on.get():
            self._rt_log("Pornesc protecția real-time…")
            self.folder_watcher = watcher.FolderWatcher(
                self.cfg["watched_folders"],
                on_new_file=lambda p: self.events.put(("rt_file", p)),
                log=lambda m: self.events.put(("rt_log", m)))
            self.folder_watcher.prime()
            self.folder_watcher.start()
            self.proc_monitor = watcher.ProcessMonitor(
                on_new_process=lambda pid, n, p: self.events.put(
                    ("rt_proc", (pid, n, p))),
                log=lambda m: self.events.put(("rt_log", m)))
            self.proc_monitor.start()
        else:
            self._rt_log("Opresc protecția real-time…")
            if self.folder_watcher:
                self.folder_watcher.stop()
            if self.proc_monitor:
                self.proc_monitor.stop()

    def _handle_rt_file(self, path):
        det = engine.scan_file(path, self.hashes, self.strings,
                               self.allowlist, self.baseline)
        if det and det.level != "clean":
            self._rt_log(f"[!] {LEVEL_RO[det.level]} ({det.score}): {path}")
            self._prompt_decision(det, context="fișier nou")

    def _handle_rt_proc(self, pid, name, path):
        det = engine.scan_file(path, self.hashes, self.strings,
                               self.allowlist, self.baseline)
        if det and det.level != "clean":
            self._rt_log(f"[!] proces {name} (PID {pid}) — "
                         f"{LEVEL_RO[det.level]} ({det.score})")
            kill = messagebox.askyesno(
                "MiniAV — proces suspect",
                f"Procesul {name} (PID {pid}) pare {LEVEL_RO[det.level]} "
                f"(scor {det.score}).\n\n{chr(10).join(det.reasons)}\n\n"
                f"Îl opresc acum?")
            if kill:
                ok = watcher.kill_process(pid)
                self._rt_log(f"    kill PID {pid}: {'ok' if ok else 'eșuat'}")
                self._prompt_decision(det, context="proces oprit")

    def _prompt_decision(self, det, context=""):
        if self.auto_q.get() and det.score >= 100:
            self._apply_decision(det, "quarantine", silent=True)
            self._rt_log(f"    auto-carantină (confirmat): {det.path}")
            return
        msg = (f"{context}\n\nFișier: {det.path}\n"
               f"Nivel: {LEVEL_RO[det.level]}  (scor {det.score})\n"
               f"Amenințare: {det.threat or '—'}\n\n"
               f"Motive:\n- " + "\n- ".join(det.reasons) +
               "\n\nDa = carantină, Nu = îl las, Cancel = caut online")
        r = messagebox.askyesnocancel("MiniAV — decizie", msg)
        if r is True:
            self._apply_decision(det, "quarantine")
        elif r is None:
            self._open_lookup(det)

    # ---- decizii pe detectie ---------------------------------------------
    def _on_select_detection(self, _evt):
        sel = self.tree.selection()
        if not sel:
            return
        det = self.detections.get(sel[0])
        if not det:
            return
        self.detail_txt.delete("1.0", "end")
        self.detail_txt.insert("end", f"Fișier: {det.path}\n")
        self.detail_txt.insert("end", f"SHA256: {det.sha256}\n")
        self.detail_txt.insert("end",
                               f"Nivel: {LEVEL_RO[det.level]}   Scor: {det.score}\n")
        if det.threat:
            self.detail_txt.insert("end", f"Amenințare: {det.threat}\n")
        self.detail_txt.insert("end", "Motive:\n  - " + "\n  - ".join(det.reasons))

    def _selected_detection(self):
        sel = self.tree.selection()
        return self.detections.get(sel[0]) if sel else None

    def _decide(self, action):
        det = self._selected_detection()
        if not det:
            messagebox.showinfo("MiniAV", "Selectează un rând mai întâi.")
            return
        self._apply_decision(det, action)

    def _apply_decision(self, det, action, silent=False):
        if action == "allow":
            self.allowlist.add(det.sha256)
            self.cfg["allowlist"] = sorted(self.allowlist)
            save_config(self.cfg)
            self.status.set(f"Permis: {Path(det.path).name}")
        elif action == "quarantine":
            try:
                self._quarantine(det)
                self.status.set(f"În carantină: {Path(det.path).name}")
            except Exception as e:
                if not silent:
                    messagebox.showerror("MiniAV", f"Nu am putut muta: {e}")
                return
        elif action == "delete":
            if not silent and not messagebox.askyesno(
                    "MiniAV", f"Șterg definitiv?\n{det.path}"):
                return
            try:
                os.remove(det.path)
                self.status.set(f"Șters: {Path(det.path).name}")
            except Exception as e:
                messagebox.showerror("MiniAV", f"Nu am putut șterge: {e}")
                return
        # scoate din lista de rezultate daca e acolo
        for iid, d in list(self.detections.items()):
            if d.path == det.path:
                self.tree.delete(iid)
                self.detections.pop(iid, None)

    def _quarantine(self, det):
        QUARANTINE.mkdir(exist_ok=True)
        log = json.loads(QLOG.read_text(encoding="utf-8")) if QLOG.exists() else []
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        qname = f"{stamp}_{Path(det.path).name}.quar"
        shutil.move(det.path, str(QUARANTINE / qname))
        log.append({
            "quarantined_as": qname,
            "original_path": det.path,
            "threat": det.threat or f"scor {det.score}",
            "time": datetime.now().isoformat(timespec="seconds"),
        })
        QLOG.write_text(json.dumps(log, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        self._refresh_quarantine()

    # ---- cautare online ---------------------------------------------------
    def _lookup_online(self):
        det = self._selected_detection()
        if det:
            self._open_lookup(det)

    def _open_lookup(self, det):
        key = self.vt_key.get().strip()
        if key:
            self.status.set("Interoghez VirusTotal…")
            threading.Thread(target=self._vt_worker, args=(det, key),
                             daemon=True).start()
        else:
            urls = engine.virustotal_urls(det.sha256, det.threat)
            for u in urls.values():
                webbrowser.open(u)

    def _vt_worker(self, det, key):
        res = engine.virustotal_lookup(det.sha256, key)
        self.events.put(("vt_result", (det, res)))

    # ---- carantina --------------------------------------------------------
    def _refresh_quarantine(self):
        for iid in self.qtree.get_children():
            self.qtree.delete(iid)
        if not QLOG.exists():
            return
        try:
            log = json.loads(QLOG.read_text(encoding="utf-8"))
        except Exception:
            return
        for e in log:
            self.qtree.insert("", "end", iid=e["quarantined_as"],
                              values=(e.get("time", ""), e.get("threat", ""),
                                      e.get("original_path", "")))

    def _restore_selected(self):
        sel = self.qtree.selection()
        if not sel:
            return
        log = json.loads(QLOG.read_text(encoding="utf-8"))
        for qname in sel:
            e = next((x for x in log if x["quarantined_as"] == qname), None)
            if not e:
                continue
            try:
                shutil.move(str(QUARANTINE / qname), e["original_path"])
                log.remove(e)
            except Exception as ex:
                messagebox.showerror("MiniAV", f"Restaurare eșuată: {ex}")
        QLOG.write_text(json.dumps(log, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        self._refresh_quarantine()

    def _delete_quarantined(self):
        sel = self.qtree.selection()
        if not sel or not messagebox.askyesno("MiniAV", "Șterg definitiv din carantină?"):
            return
        log = json.loads(QLOG.read_text(encoding="utf-8"))
        for qname in sel:
            try:
                (QUARANTINE / qname).unlink(missing_ok=True)
            except Exception:
                pass
            log = [x for x in log if x["quarantined_as"] != qname]
        QLOG.write_text(json.dumps(log, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        self._refresh_quarantine()

    # ---- baseline ---------------------------------------------------------
    def _build_baseline(self):
        d = filedialog.askdirectory(title="Folder pentru baseline (stare curată)")
        if not d:
            return
        self.status.set("Construiesc baseline… (poate dura)")
        threading.Thread(target=self._baseline_worker, args=(d,),
                         daemon=True).start()

    def _baseline_worker(self, folder):
        base = self.baseline or {}
        base.update(engine.build_baseline(folder))
        engine.save_baseline(BASELINE_FILE, base)
        self.baseline = base
        self.events.put(("baseline_done", len(base)))

    def _refresh_base_info(self):
        n = len(self.baseline) if self.baseline else 0
        self.base_info.set(f"Baseline curent: {n} fișiere înregistrate.")

    # ---- setari -----------------------------------------------------------
    def _add_folder(self):
        d = filedialog.askdirectory()
        if d:
            self.folders_list.insert("end", d)

    def _remove_folder(self):
        for i in reversed(self.folders_list.curselection()):
            self.folders_list.delete(i)

    def _save_settings(self):
        self.cfg["vt_api_key"] = self.vt_key.get().strip()
        self.cfg["auto_quarantine_confirmed"] = self.auto_q.get()
        self.cfg["use_baseline_in_scan"] = self.use_base.get()
        self.cfg["watched_folders"] = list(self.folders_list.get(0, "end"))
        save_config(self.cfg)
        self._refresh_rt_folders()
        self.status.set("Setări salvate.")

    def _refresh_rt_folders(self):
        self.rt_folders_lbl.set("\n".join(self.cfg["watched_folders"]) or "(niciunul)")

    # ---- jurnal real-time -------------------------------------------------
    def _rt_log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.rt_log.config(state="normal")
        self.rt_log.insert("end", f"{ts}  {msg}\n")
        self.rt_log.see("end")
        self.rt_log.config(state="disabled")

    # ---- bucla de evenimente (thread-safe) --------------------------------
    def _drain_events(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "progress":
                    done, total = payload
                    self.progress.config(maximum=total, value=done)
                    self.status.set(f"Scanez… {done}/{total}")
                elif kind == "detection":
                    self._add_detection_row(payload)
                elif kind == "scan_done":
                    self.btn_scan.config(state="normal")
                    self.btn_stop.config(state="disabled")
                    n = len(self.detections)
                    self.status.set(f"Scanare gata. {n} detecții.")
                elif kind == "rt_file":
                    self._handle_rt_file(payload)
                elif kind == "rt_proc":
                    self._handle_rt_proc(*payload)
                elif kind == "rt_log":
                    self._rt_log(payload)
                elif kind == "vt_result":
                    self._show_vt(*payload)
                elif kind == "baseline_done":
                    self._refresh_base_info()
                    self.status.set(f"Baseline construit: {payload} fișiere.")
        except queue.Empty:
            pass
        self.after(150, self._drain_events)

    def _add_detection_row(self, det):
        iid = self.tree.insert("", "end",
                               values=(LEVEL_RO[det.level], det.score,
                                       det.threat or "—", det.path),
                               tags=(det.level,))
        self.detections[iid] = det

    def _show_vt(self, det, res):
        if res.get("error"):
            self.status.set(f"VirusTotal: eroare — {res['error']}")
            return
        if not res.get("found"):
            messagebox.showinfo("VirusTotal",
                                f"{Path(det.path).name}\n\nNecunoscut la VirusTotal "
                                "(fișier rar sau nou).")
            return
        messagebox.showinfo(
            "VirusTotal",
            f"{Path(det.path).name}\n\n"
            f"Malițios: {res['malicious']}   Suspect: {res['suspicious']}\n"
            f"Curat: {res['harmless']}   Nedetectat: {res['undetected']}\n"
            f"Etichetă: {res.get('label') or '—'}\n"
            f"Nume cunoscute: {', '.join(res.get('names', [])) or '—'}")
        self.status.set("VirusTotal: verdict primit.")

    def _on_close(self):
        if self.folder_watcher:
            self.folder_watcher.stop()
        if self.proc_monitor:
            self.proc_monitor.stop()
        self.destroy()


if __name__ == "__main__":
    MiniAV().mainloop()
