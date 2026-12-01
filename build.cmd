@echo off
setlocal EnableExtensions DisableDelayedExpansion

if /i "%~1"=="--help" goto :usage
if /i "%~1"=="/?" goto :usage
if not "%~2"=="" goto :invalid_args
if not "%~1"=="" if /i not "%~1"=="--with-tools" goto :invalid_args

pushd "%~dp0" || exit /b 1

where cargo.exe >nul 2>nul
if errorlevel 1 if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo.exe >nul 2>nul
if errorlevel 1 (
    echo ERROR: Install Rust with rustup and the Microsoft C++ Build Tools, then run build.cmd again. 1>&2
    goto :failed
)

echo Building CrackOrTrap with the versions in Cargo.lock...
cargo.exe build --release --locked --target-dir target
if errorlevel 1 (
    echo ERROR: The release build failed. See Cargo's output above. 1>&2
    goto :failed
)

copy /b /y "target\release\crackortrap.exe" "CrackOrTrap.exe" >nul
if errorlevel 1 (
    echo ERROR: Could not copy the release executable. Close CrackOrTrap if it is running and try again. 1>&2
    goto :failed
)

if /i "%~1"=="--with-tools" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\download_tools.ps1"
    if errorlevel 1 (
        echo ERROR: CrackOrTrap.exe was built, but offline tool setup failed. 1>&2
        goto :failed
    )
)

echo Built "%CD%\CrackOrTrap.exe"
popd
exit /b 0

:failed
popd
exit /b 1

:invalid_args
echo Usage: build.cmd [--with-tools] 1>&2
exit /b 2

:usage
echo Usage: build.cmd [--with-tools]
echo   --with-tools  Also download local scanner tools and YARA-Forge Core.
exit /b 0
