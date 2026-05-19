@echo off
:: ══════════════════════════════════════════════════════
::  AI Memory Forensics Framework — Windows Setup Script
:: ══════════════════════════════════════════════════════

title AI Memory Forensics Framework v2.1

echo.
echo  ╔══════════════════════════════════════════════════╗
echo  ║   AI Memory Forensics ^& Malware Investigation   ║
echo  ║            Framework v2.1 Setup                 ║
echo  ╚══════════════════════════════════════════════════╝
echo.

:: Check Python
echo [1/5] Checking Python version...
python --version >nul 2>&1
if errorlevel 1 (
    echo  X Python not found. Install from https://python.org
    pause & exit /b 1
)
echo  OK Python found

:: Virtual environment
echo [2/5] Setting up virtual environment...
if not exist "venv" (
    python -m venv venv
    echo  OK Virtual environment created
) else (
    echo  OK Virtual environment exists
)

call venv\Scripts\activate.bat

:: Dependencies
echo [3/5] Installing dependencies...
pip install --upgrade pip -q
pip install -r requirements.txt -q
echo  OK Dependencies installed

:: Directories
echo [4/5] Preparing directories...
if not exist "uploads" mkdir uploads
if not exist "reports" mkdir reports
echo  OK Directories ready

:: Check Volatility
echo [5/5] Checking Volatility 3...
vol --help >nul 2>&1
if errorlevel 1 (
    echo  ! Volatility 3 not found - simulation mode will be used
    echo    Install: pip install volatility3
) else (
    echo  OK Volatility 3 found
)

echo.
echo  ==========================================
echo   Starting server at http://localhost:8000
echo  ==========================================
echo.

cd backend
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload

pause
