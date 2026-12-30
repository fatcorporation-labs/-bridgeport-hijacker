@echo off
setlocal
echo === Fat Corp Bridgeport Hijacker v1.0.0 Bench ===
py --version || (echo Python not found & exit /b 1)
py -c "import cryptography" 2>nul || (echo Installing cryptography... & py -m pip install cryptography)
py bridgeport_dispatcher.py
if errorlevel 1 (
    echo FAIL: dyno or audit chain check failed.
    exit /b 1
)
echo === PASS: audit chain verified ===
endlocal
