@echo off
Title CloakVault Safe Chat v1.3.2 Launcher
cd /d "%~dp0"

taskkill /F /IM CloakVault.exe >nul 2>nul

python -c "import sys" >nul 2>nul
if %errorlevel% equ 0 goto :run_python

py -3 -c "import sys" >nul 2>nul
if %errorlevel% equ 0 goto :run_pylauncher

echo [CloakVault] Python 3 was not found on this PC.
echo Install Python 3.10+ from python.org and check Add Python to PATH.
pause
exit /b 1

:run_python
python "%~dp0app_launcher.py" --boot-check
if errorlevel 1 goto :boot_failed
where pythonw >nul 2>nul
if %errorlevel% equ 0 (
    start "" pythonw "%~dp0app_launcher.py"
    exit /b 0
)
start "" python "%~dp0app_launcher.py"
exit /b 0

:run_pylauncher
py -3 "%~dp0app_launcher.py" --boot-check
if errorlevel 1 goto :boot_failed
where pyw >nul 2>nul
if %errorlevel% equ 0 (
    start "" pyw -3 "%~dp0app_launcher.py"
    exit /b 0
)
start "" py -3 "%~dp0app_launcher.py"
exit /b 0

:boot_failed
echo.
echo [CloakVault] Startup check reported an error above.
pause
exit /b 1
