@echo off
rem Starts the phishing backend on http://127.0.0.1:8088 for the Chrome extension.
rem Uses PHISHING_PHP if set, else Laragon's PHP, else php.exe on PATH. Keep this window open.
setlocal
set "PHP=%PHISHING_PHP%"
if not defined PHP for /d %%D in ("C:\laragon\bin\php\php-8*") do if exist "%%D\php.exe" set "PHP=%%D\php.exe"
if not defined PHP for %%P in (php.exe) do if not "%%~$PATH:P"=="" set "PHP=%%~$PATH:P"
if not defined PHP (
  echo PHP 8.1 or newer was not found. Install Laragon or PHP for Windows, or set PHISHING_PHP to php.exe.
  pause
  exit /b 1
)
"%PHP%" "%~dp0start-backend.php" %*
if errorlevel 1 pause
