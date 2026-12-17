@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "SIGN_ARGS="
if exist "tools\release.jks" (
    set "SIGN_ARGS=--keystore tools\release.jks --ks-alias coldshine --ks-pass Baiyiren109-"
)

python pipeline.py build ^
  --apk input\RollingSky-6.0.1-orig.apk ^
  --out-apk dist\RollingSky-6.0.1-noshell.apk ^
  --profile configs\profile.6.0.1.json ^
  %SIGN_ARGS% ^
  --install --launch

if errorlevel 1 (
    echo [ERROR] Build failed!
    pause
    exit /b 1
)
echo [OK] Build, sign, install, and launch completed!
pause
