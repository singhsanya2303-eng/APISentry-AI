@echo off
setlocal
cd /d "%~dp0"
set "OUT=%LOCALAPPDATA%\APISentry-Pilot"
if not exist "%OUT%" mkdir "%OUT%" || goto fail
set "PY=%OUT%\env\Scripts\python.exe"
if not exist "%PY%" python -m venv "%OUT%\env" || goto fail
"%PY%" -m pip install -r requirements-test.txt || goto fail
set "LOG=%OUT%\pilot-%RANDOM%-%RANDOM%.jsonl"
echo Keep this window open and the computer awake for 24 hours.
echo Local synthetic test only. Output is in "%LOG%"
"%PY%" pilot_watch.py --start "%LOG%" || goto fail
"%PY%" pilot_report.py --bound "%LOG%" || goto fail
echo Observation verified. Review remaining release checks separately.
pause
exit /b 0
:fail
echo Pilot incomplete. Preserve the log. Do not combine separate runs.
pause
exit /b 1
