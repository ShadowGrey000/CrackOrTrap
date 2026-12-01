@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "WITH_TOOLS=0"
set "DO_SIGN=0"
set "DO_ZIP=0"

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--help" goto :usage
if /i "%~1"=="/?" goto :usage
if /i "%~1"=="--with-tools" (
    set "WITH_TOOLS=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--sign" (
    set "DO_SIGN=1"
    shift
    goto :parse_args
)
if /i "%~1"=="--zip" (
    set "DO_ZIP=1"
    shift
    goto :parse_args
)
goto :invalid_args

:args_done
pushd "%~dp0" || exit /b 1

where cargo.exe >nul 2>nul
if errorlevel 1 if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo.exe >nul 2>nul
if errorlevel 1 (
    echo ERROR: Install Rust with rustup and the Microsoft C++ Build Tools, then run build.cmd again. 1>&2
    goto :failed
)

echo Building lean CrackOrTrap UI binary (without embedded YARA-X / PE engine)...
cargo.exe build --release --locked --no-default-features --features gui --bin crackortrap --target-dir target
if errorlevel 1 (
    echo ERROR: The UI release build failed. See Cargo's output above. 1>&2
    goto :failed
)

echo Building standalone local PE/YARA-X worker (tools\crackortrap-static.exe)...
cargo.exe build --release --locked --no-default-features --features static-engine --bin crackortrap-static --target-dir target
if errorlevel 1 (
    echo ERROR: The static-engine worker build failed. See Cargo's output above. 1>&2
    goto :failed
)

copy /b /y "target\release\crackortrap.exe" "CrackOrTrap.exe" >nul
if errorlevel 1 (
    echo ERROR: Could not copy CrackOrTrap.exe. Close CrackOrTrap if it is running and try again. 1>&2
    goto :failed
)

if not exist "tools" mkdir "tools"
copy /b /y "target\release\crackortrap-static.exe" "tools\crackortrap-static.exe" >nul
if errorlevel 1 (
    echo ERROR: Could not copy tools\crackortrap-static.exe. Close any running scan and try again. 1>&2
    goto :failed
)

if "%WITH_TOOLS%"=="1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\download_tools.ps1"
    if errorlevel 1 (
        echo ERROR: Binaries were built, but offline tool setup failed. 1>&2
        goto :failed
    )
)

if "%DO_SIGN%"=="1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\sign_release.ps1"
    if errorlevel 1 (
        echo ERROR: Authenticode signing failed. 1>&2
        goto :failed
    )
)

if "%DO_ZIP%"=="1" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\package_release.ps1"
    if errorlevel 1 (
        echo ERROR: Release ZIP packaging failed. 1>&2
        goto :failed
    )
)

echo Built "%CD%\CrackOrTrap.exe" and "%CD%\tools\crackortrap-static.exe"
popd
exit /b 0

:failed
popd
exit /b 1

:invalid_args
echo Usage: build.cmd [--with-tools] [--sign] [--zip] 1>&2
exit /b 2

:usage
echo Usage: build.cmd [--with-tools] [--sign] [--zip]
echo   --with-tools  Also download local scanner tools and YARA-Forge Core.
echo   --sign        Authenticode-sign CrackOrTrap.exe and tools\crackortrap-static.exe
echo                 (requires CRACKORTRAP_SIGN_THUMBPRINT or CRACKORTRAP_SIGN_PFX).
echo   --zip         Package a clean CrackOrTrap-^<version^>-windows-x64.zip release archive.
exit /b 0
