@echo off
REM Phishing Triage - one-click start for Windows
cd /d "%~dp0backend"
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  py -3 -m venv .venv 2>nul || python -m venv .venv
)
call ".venv\Scripts\activate.bat"
python -m pip install -q -r requirements.txt
if not exist ".env" copy ".env.example" ".env" >nul
echo.
echo  Phishing Triage is starting...
echo  Open http://127.0.0.1:8000 in your browser  (API docs: http://127.0.0.1:8000/api/docs)
echo  Press Ctrl+C to stop.
echo.
python -m uvicorn main:app --host 127.0.0.1 --port 8000
