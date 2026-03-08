@echo off
echo ============================================================
echo  SAS DeviceNet Diagnostics Tool — Build Script
echo  Southern Automation Solutions
echo ============================================================
echo.

echo [1/3] Installing Python dependencies...
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies. Check your Python/pip installation.
    pause
    exit /b 1
)

echo.
echo [2/3] Building executable...
pyinstaller --onefile --windowed --name "SAS-DeviceNet" ^
    --add-data "assets;assets" ^
    --collect-all customtkinter ^
    --hidden-import pycomm3 ^
    --hidden-import psutil ^
    --icon "assets\icon.ico" ^
    main.py

if errorlevel 1 (
    echo ERROR: Build failed. Check the output above for details.
    pause
    exit /b 1
)

echo.
echo [3/3] Build complete!
echo.
echo  Output: dist\SAS-DeviceNet.exe
echo  Copy this file to a USB drive for deployment.
echo.
pause
