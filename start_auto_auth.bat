@echo off
setlocal
set "APP_DIR=%~dp0"
set "PYW=%LOCALAPPDATA%\Python\bin\pythonw.exe"
if exist "%PYW%" goto :run
for /f "delims=" %%I in ('where pythonw.exe 2^>nul') do (
    set "PYW=%%I"
    goto :run
)
echo pythonw.exe not found. Please install Python with tkinter and run: python -m pip install -r requirements.txt
pause
exit /b 1
:run
start "" "%PYW%" "%APP_DIR%auto_auth.py" %*
exit /b 0
