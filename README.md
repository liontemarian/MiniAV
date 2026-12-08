# MiniAV — Personal Antivirus

A lightweight, user-mode antivirus for Windows written in pure Python, built around one principle: **it detects and explains, you decide.**

## Features
- **On-demand scanning** with a 0–100 risk score and human-readable reasons.
- **Real-time protection** — watches folders such as Downloads/Temp and checks new processes at launch.
- **Baseline** — snapshot your clean system; any new or modified file afterwards scores higher.
- **Quarantine** with logging and one-click restore.
- **Optional VirusTotal lookup** (bring your own free API key).

## How detection works
1. **Signatures** — known SHA-256 hashes and string patterns (`signatures/*.json`).
2. **Heuristics** — PE section anomalies, high entropy (packed/encrypted code), suspicious strings and APIs.
3. **Baseline deviation** — new or changed files compared to your clean snapshot.

Thresholds: ≥40 suspicious, ≥70 dangerous.

## Tech stack
Python 3 · Tkinter GUI · standard library only

## Getting started
```bash
cp config.example.json config.json   # optional: add your VirusTotal key there
python gui.py                        # or double-click start.bat
```

## Limitations
User-mode only (no kernel driver), no self-protection. It is a learning project and a personal safety net, not a replacement for a commercial AV.

Detailed guide (Romanian): [README.ro.md](README.ro.md)
