@echo off
Title CloakVault Pro v1.3.1 Standalone .EXE Compiler
cd /d "%~dp0"

echo ==========================================================================
echo   CloakVault Pro v1.3.1 Standalone .EXE Builder - Closing Old Window...
echo ==========================================================================
echo.

taskkill /F /IM CloakVault.exe >nul 2>nul

python -c "import sys" >nul 2>nul
if %errorlevel% equ 0 goto :build_with_python

py -3 -c "import sys" >nul 2>nul
if %errorlevel% equ 0 goto :build_with_py

echo [ERROR] Python 3 was not found on this developer PC.
echo         Install Python 3.10+ from python.org to compile CloakVault.exe.
pause
exit /b 1

:build_with_python
python "%~dp0exe_builder.py"
if errorlevel 1 goto :build_failed
goto :build_done

:build_with_py
py -3 "%~dp0exe_builder.py"
if errorlevel 1 goto :build_failed
goto :build_done

:build_failed
echo.
echo [ERROR] Build stopped due to an error above.
pause
exit /b 1

:build_done
echo.
echo [SUCCESS] CloakVault.exe v1.3.1 with Pro Document Shield has launched!
pause
exit /b 0
