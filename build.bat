@echo off
setlocal
rem Builds NucleusRedirector.asi for x64 and x86 (bin\x64, bin\x86).

set "ROOT=%~dp0"
set "VCVARS="
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VCVARS=%%i\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VCVARS%" (
    echo vcvarsall.bat not found
    exit /b 1
)

call :build x64 || exit /b 1
call :build x86 || exit /b 1
echo.
echo Done: bin\x64\NucleusRedirector.asi  bin\x86\NucleusRedirector.asi
exit /b 0

:build
setlocal
set "ARCH=%~1"
set "OUT=%ROOT%bin\%ARCH%"
set "OBJ=%ROOT%obj\%ARCH%"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
call "%VCVARS%" %ARCH% >nul || exit /b 1

set "MH=%ROOT%third_party\minhook"
if "%ARCH%"=="x64" (set "HDE=%MH%\src\hde\hde64.c") else (set "HDE=%MH%\src\hde\hde32.c")

echo === Building %ARCH% ===
cl /nologo /LD /O2 /MT /EHsc /std:c++17 /W3 /DNDEBUG /DUNICODE /D_UNICODE ^
   /I"%MH%\include" /Fo"%OBJ%\\" ^
   "%ROOT%src\NucleusRedirector.cpp" ^
   "%MH%\src\hook.c" "%MH%\src\buffer.c" "%MH%\src\trampoline.c" "%HDE%" ^
   /Fe"%OUT%\NucleusRedirector.asi" ^
   /link /DLL ws2_32.lib iphlpapi.lib user32.lib || exit /b 1
endlocal
exit /b 0
