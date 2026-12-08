@echo off
rem Lanseaza MiniAV fara fereastra de consola.
rem Daca pythonw nu e in PATH, inlocuieste cu calea completa, ex:
rem   "C:\Users\YOUR_USER\AppData\Local\Programs\Python\Python312\pythonw.exe" gui.py
cd /d "%~dp0"
start "" pythonw gui.py
