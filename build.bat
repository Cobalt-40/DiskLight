@echo off
setlocal enabledelayedexpansion

REM DiskLight build script — supports MinGW-w64 (primary) and MSVC (cl.exe).
REM Zero CMake, zero network libraries.
REM Usage:
REM   build.bat          (build DiskLight.exe + run tests, auto-select compiler)
REM   build.bat mingw    (force 64-bit MinGW-w64)
REM   build.bat msvc     (force MSVC cl.exe)
REM   build.bat clean    (remove build directory)

set "MODE=%~1"
if "%MODE%"=="" set "MODE=auto"

if /I "%MODE%"=="clean" (
    if exist build rmdir /S /Q build
    echo Cleaned build directory.
    exit /b 0
)

if /I "%MODE%"=="msvc" goto :build_msvc
if /I "%MODE%"=="mingw" goto :build_mingw

REM Auto mode: prefer 64-bit MinGW-w64, fall back to MSVC if in Developer Prompt.
where x86_64-w64-mingw32-gcc >nul 2>nul && goto :build_mingw
if exist "D:\Tools\mingw64\mingw64\bin\x86_64-w64-mingw32-gcc.exe" goto :build_mingw
where cl >nul 2>nul && goto :build_msvc

echo ERROR: No supported compiler found.
echo Install 64-bit MinGW-w64 (WinLibs) or run from a Visual Studio Developer Prompt.
exit /b 1

:build_mingw
where x86_64-w64-mingw32-gcc >nul 2>nul
if errorlevel 1 (
    if exist "D:\Tools\mingw64\mingw64\bin\x86_64-w64-mingw32-gcc.exe" (
        set "PATH=D:\Tools\mingw64\mingw64\bin;%PATH%"
    ) else (
        echo ERROR: x86_64-w64-mingw32-gcc not found.
        exit /b 1
    )
)
echo [DiskLight] Building with MinGW-w64...
mingw32-make all
exit /b %ERRORLEVEL%

:build_msvc
where cl >nul 2>nul
if errorlevel 1 (
    echo ERROR: cl.exe not found. Run from a Visual Studio x64 Developer Command Prompt.
    exit /b 1
)
if not exist build mkdir build
echo [DiskLight] Building resources with rc.exe...
rc /nologo /Ires /fobuild\DiskLight.res res\DiskLight.rc
if errorlevel 1 exit /b %ERRORLEVEL%

echo [DiskLight] Building DiskLight.exe with MSVC...
cl /nologo /std:c17 /W4 /WX /O2 /utf-8 ^
   /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 ^
   /Icore /Iui ^
   core\dl_format.c core\dl_safety.c core\dl_system.c core\dl_scanner.c core\dl_quarantine.c core\dl_config.c ^
   ui\dl_ui.c ui\main.c build\DiskLight.res ^
   /Fobuild\ /Fe:build\DiskLight.exe ^
   /link /SUBSYSTEM:WINDOWS kernel32.lib user32.lib gdi32.lib comctl32.lib shell32.lib advapi32.lib shlwapi.lib ole32.lib uuid.lib
if errorlevel 1 exit /b %ERRORLEVEL%

echo [DiskLight] Building & running headless tests with MSVC...
cl /nologo /std:c17 /W4 /WX /O2 /utf-8 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /Icore ^
   core\dl_format.c core\dl_safety.c core\dl_system.c core\dl_scanner.c core\dl_quarantine.c core\dl_config.c tests\test_core.c ^
   /Fobuild\ /Fe:build\test_core.exe /link kernel32.lib user32.lib advapi32.lib shell32.lib shlwapi.lib ole32.lib uuid.lib
if errorlevel 1 exit /b %ERRORLEVEL%
cl /nologo /std:c17 /W4 /WX /O2 /utf-8 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /Icore ^
   core\dl_format.c core\dl_safety.c core\dl_system.c core\dl_scanner.c core\dl_quarantine.c core\dl_config.c tests\test_scanner.c ^
   /Fobuild\ /Fe:build\test_scanner.exe /link kernel32.lib user32.lib advapi32.lib shell32.lib shlwapi.lib ole32.lib uuid.lib
if errorlevel 1 exit /b %ERRORLEVEL%
cl /nologo /std:c17 /W4 /WX /O2 /utf-8 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /Icore ^
   core\dl_format.c core\dl_safety.c core\dl_system.c core\dl_scanner.c core\dl_quarantine.c core\dl_config.c tests\test_quarantine.c ^
   /Fobuild\ /Fe:build\test_quarantine.exe /link kernel32.lib user32.lib advapi32.lib shell32.lib shlwapi.lib ole32.lib uuid.lib
if errorlevel 1 exit /b %ERRORLEVEL%
build\test_core.exe && build\test_scanner.exe && build\test_quarantine.exe
exit /b %ERRORLEVEL%
