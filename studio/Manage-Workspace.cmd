@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" manage.py
) else (
  echo Run Start-Workspaces.cmd first.
)
pause
