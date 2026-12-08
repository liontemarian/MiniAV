# MiniAV — antivirus personal

Antivirus on-demand + protecție real-time, user-mode, pentru Windows.
Scris în Python standard, **fără pachete externe** (doar Python + Tkinter,
care vin împreună pe Windows).

Principiu: aplicația **detectează și îți explică**, dar **tu decizi** ce se
întâmplă cu fiecare fișier (permit / carantină / șterg).

## Fișiere

```
miniav/
  gui.py              <- pornește aplicația de aici
  engine.py           <- motorul de detecție
  watcher.py          <- protecția real-time
  miniav.py           <- versiunea pe linie de comandă (opțional)
  signatures/
    base.json         <- baza de semnături (EICAR la start)
  quarantine/         <- se creează singur
  config.json         <- se creează singur (setările tale)
  baseline.json       <- se creează când construiești un baseline
```

## Pornire

Ai nevoie de Python 3 (de pe python.org). Apoi:

```
python gui.py          # cu fereastră de consolă
pythonw gui.py         # fără consolă (dublu-click pe start.bat)
```

## Ce face

**Scanare** — alegi un folder/fișier, îți arată tot ce iese peste „curat”,
cu scor și motive. Selectezi un rând → vezi detalii și decizi.

**Protecție real-time** — pornești din tab-ul respectiv:
- *watcher pe foldere* (Downloads, Temp, Desktop): un fișier nou e scanat
  în momentul în care aterizează, înainte să-l rulezi;
- *monitor de procese*: un proces nou e verificat la pornire; dacă e rău,
  te întreabă dacă să-l omoare.

**Baseline** — hash-uiești sistemul cât e curat. De atunci, orice fișier nou
sau modificat primește scor în plus. Ăsta e avantajul tău față de un AV
comercial: tu știi ce ar trebui să existe pe mașina ta, ei nu.

**Carantină** — fișierele izolate sunt mutate și redenumite `.quar`, cu log.
Le poți restaura oricând.

**Căutare online** — la o amenințare, deschide VirusTotal + Google pe hash-ul
fișierului. Dacă pui o cheie VirusTotal (gratuită) în Setări, primești
verdictul celor ~70 de motoare direct în aplicație.

## Cum detectează (scor 0–100)

1. **Semnături** — hash SHA256 cunoscut (100) sau pattern de string (85).
2. **Heuristici** — secțiuni PE writable+executabile, entropie mare în
   secțiuni (packed/criptat), entry point anormal, string-uri de tip
   `powershell -enc`, `CreateRemoteThread`, Run keys etc.
3. **Baseline** — fișier nou (+15) sau modificat (+35) față de starea curată.

Praguri: ≥40 suspect, ≥70 periculos.

## Limite (sincer)

- E **user-mode**, nu driver kernel. Prinde fișiere pe disc înainte de rulare
  și omoară procese *imediat după* pornire — nu poate interzice execuția
  înainte de prima instrucțiune. Pentru „descarc ceva dubios și îl rulez”
  acoperă aproape tot.
- Fără self-protection: un malware cu drepturi de admin îl poate opri.
- Detecția pe semnături prinde doar ce e în `base.json`. Heuristicile și
  baseline-ul acoperă necunoscutul, dar nu la nivelul unui AV comercial cu
  milioane de sample-uri și ML. De aceea baseline-ul (care e specific ție) e
  cea mai valoroasă piesă.

## Cum crești baza de semnături

În `signatures/` pui oricâte fișiere `.json`:

```json
{
  "hashes": { "<sha256>": "Nume.Amenintare" },
  "strings": [
    { "name": "Regula.X", "text": "sir de cautat" },
    { "name": "Regula.Y", "hex": "4d5a90000300" }
  ]
}
```
