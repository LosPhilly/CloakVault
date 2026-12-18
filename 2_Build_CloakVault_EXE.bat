@echo off
Title CloakVault Standalone Windows .EXE Compiler
cd /d "%~dp0"

echo ==========================================================================
echo   CloakVault Standalone Windows .EXE Builder - Customer Release Compiler
echo ==========================================================================
echo.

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
echo [SUCCESS] Standalone CloakVault.exe is ready inside the dist folder!
pause
exit /b 0
