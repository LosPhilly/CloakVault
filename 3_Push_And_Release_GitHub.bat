@echo off
Title CloakVault - One-Click Upload to LosPhilly/CloakVault
cd /d "%~dp0"

echo ==========================================================================
echo   CloakVault - One-Click Upload to github.com/LosPhilly/CloakVault
echo ==========================================================================
echo.

where git >nul 2>nul
if %errorlevel% equ 0 goto :git_ready

if exist "C:\Program Files\Git\cmd\git.exe" (
    set "PATH=C:\Program Files\Git\cmd;%PATH%"
    goto :git_ready
)
if exist "%LOCALAPPDATA%\Programs\Git\cmd\git.exe" (
    set "PATH=%LOCALAPPDATA%\Programs\Git\cmd;%PATH%"
    goto :git_ready
)
goto :no_git

:git_ready
if not exist ".git" (
    git init
)
git branch -M main

git config user.name >nul 2>nul
if errorlevel 1 (
    git config user.name "LosPhilly"
)
git config user.email >nul 2>nul
if errorlevel 1 (
    git config user.email "LosPhilly@users.noreply.github.com"
)

echo [1/4] Staging all CloakVault v0.3.2 files...
git add -A
git diff --cached --quiet
if errorlevel 1 (
    git commit -m "Launch CloakVault Safe Chat v0.3.2 - Browser Store shield and automated Windows EXE CI"
)

echo [2/4] Connecting to https://github.com/LosPhilly/CloakVault.git...
git remote remove origin >nul 2>nul
git remote add origin https://github.com/LosPhilly/CloakVault.git

echo [3/4] Uploading main branch to GitHub...
git push -u origin main --force
if errorlevel 1 goto :push_failed

echo [4/4] Publishing release tag v0.3.2 to trigger automatic CloakVault.exe cloud build...
git tag -f v0.3.2
git push -f origin v0.3.2
if errorlevel 1 goto :push_failed

echo https://github.com/LosPhilly/CloakVault/blob/main/PRIVACY_POLICY.md| clip

echo.
echo [SUCCESS] CloakVault v0.3.2 is now LIVE at https://github.com/LosPhilly/CloakVault
echo [COPIED]  Your Store Privacy Policy URL was copied to your clipboard:
echo           https://github.com/LosPhilly/CloakVault/blob/main/PRIVACY_POLICY.md
echo.
echo Opening GitHub Actions so you can watch CloakVault.exe finish compiling...
start "" "https://github.com/LosPhilly/CloakVault/actions"
start "" "https://github.com/LosPhilly/CloakVault"
pause
exit /b 0

:no_git
echo [ERROR] Git for Windows was not found on this PC.
echo         Install Git from https://git-scm.com/download/win and double-click this file again.
pause
exit /b 1

:push_failed
echo.
echo [ERROR] GitHub sign-in or upload did not finish.
echo         If a GitHub sign-in window popped up, complete sign-in and double-click this file again.
pause
exit /b 1
