@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" launcher.py
) else (
  where py >nul 2>nul
  if errorlevel 1 (
    python launcher.py
  ) else (
    py -3 launcher.py
  )
)
if errorlevel 1 echo Check Python 3.12, network for installation and folder permissions.
pause
