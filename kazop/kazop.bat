@echo off
title Kazop - Internet Cafe Pentest Framework
color 0A
cd /d "%~dp0"
python kazop.py %*
if errorlevel 1 (
    echo.
    echo [!] Python not found or error occurred.
    echo     Install Python 3.8+: https://python.org
    echo     Or: winget install Python.Python.3.12
    pause
)
