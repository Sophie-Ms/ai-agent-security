@echo off
REM ============================================================
REM  AI Agent Security — Windows Quick Setup Script
REM  Run this once after cloning: setup.bat
REM ============================================================

echo.
echo ===================================================
echo   AI Agent Security Project — Setup
echo ===================================================
echo.

REM Check if venv already exists
IF EXIST "venv\Scripts\activate.bat" (
    echo [OK] Virtual environment already exists.
) ELSE (
    echo [1/3] Creating Python virtual environment...
    python -m venv venv
    IF ERRORLEVEL 1 (
        echo [ERROR] Failed to create venv. Make sure Python 3.10+ is installed.
        pause
        exit /b 1
    )
    echo [OK] venv created.
)

echo.
echo [2/3] Installing dependencies...
call venv\Scripts\pip install -r requirements.txt --quiet
IF ERRORLEVEL 1 (
    echo [ERROR] pip install failed. Check requirements.txt.
    pause
    exit /b 1
)
echo [OK] Dependencies installed.

echo.
echo [3/3] Setting up .env file...
IF EXIST ".env" (
    echo [OK] .env already exists.
) ELSE (
    copy .env.example .env
    echo [ACTION NEEDED] Open .env and add your GEMINI_API_KEY
    echo   Get a free key at: https://aistudio.google.com/apikey
    notepad .env
)

echo.
echo ===================================================
echo   Setup complete! Next steps:
echo.
echo   1. Add GEMINI_API_KEY to .env (if not done)
echo   2. Ingest docs:    venv\Scripts\python ingest.py
echo   3. Chat with bot:  venv\Scripts\python main.py
echo   4. Run attacks:    venv\Scripts\python attacks\run_attacks.py
echo ===================================================
echo.
pause
