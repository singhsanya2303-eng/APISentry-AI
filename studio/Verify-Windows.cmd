@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv || goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements-test.txt || goto fail
".venv\Scripts\python.exe" verify.py || goto fail
goto done
:fail
echo Verification failed. Check Python 3.12 and package installation.
:done
pause
