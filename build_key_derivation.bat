@echo off
setlocal

rem Some user PATH entries contain embedded quotes and break cmd batch parsing.
set "PATH=%PATH:"=%"

call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat" -arch=x64
if errorlevel 1 exit /b %errorlevel%

cd /d "%~dp0"

cl /nologo /MD /EHsc /DKEY_DERIVATION_TEST_MAIN key_derivation.c uds_storage.c /I .\vcpkg\installed\x64-windows\include /link /LIBPATH:.\vcpkg\installed\x64-windows\lib mbedtls.lib mbedx509.lib mbedcrypto.lib bcrypt.lib legacy_stdio_definitions.lib ucrt.lib vcruntime.lib msvcrt.lib /OUT:key_derivation.exe
exit /b %errorlevel%
