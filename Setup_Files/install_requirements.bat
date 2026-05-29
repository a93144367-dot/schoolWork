@echo off
cd /d "%~dp0.."
echo ========================================================
echo Installing required libraries for KMS PROJECT...
echo מתקין את הספריות הנדרשות לפרויקט...
echo ========================================================
echo.

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r "Setup_Files\requirements.txt"
) else (
    python -m pip install --upgrade pip
    python -m pip install -r "Setup_Files\requirements.txt"
)

echo.
echo ========================================================
echo Installation completed! / ההתקנה הסתיימה!
echo You can now run the server and client.
echo ========================================================
pause
