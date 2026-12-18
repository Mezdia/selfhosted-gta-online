@echo off
REM Host (Windows/zig) build for local development and tests.
REM Usage: plugin\build-host.cmd [configure|build|test|clean|all]
setlocal
set LSO_ROOT=%~dp0
if "%LSO_ROOT:~-1%"=="\" set LSO_ROOT=%LSO_ROOT:~0,-1%
set CMAKE=C:\Users\Mehdi-vm\.lsodev\cmake-3.30.5-windows-x86_64\bin\cmake.exe
set NINJA=C:\Users\Mehdi-vm\.lsodev\ninja\ninja.exe
set ZIGCXX=C:\Users\Mehdi-vm\.lsodev\zig-c++.bat
set ZIGCC=C:\Users\Mehdi-vm\.lsodev\zig-cc.bat
set ZIGAR=C:\Users\Mehdi-vm\.lsodev\zig-ar.bat
set CTEST=C:\Users\Mehdi-vm\.lsodev\cmake-3.30.5-windows-x86_64\bin\ctest.exe
set BUILDDIR=%LSO_ROOT%\build-host

set ACTION=%1
if "%ACTION%"=="" set ACTION=all

if "%ACTION%"=="configure" goto cfg
if "%ACTION%"=="build" goto build
if "%ACTION%"=="test" goto test
if "%ACTION%"=="clean" goto clean
if "%ACTION%"=="all" goto all

:all
call :do_configure || exit /b 1
call :do_build || exit /b 1
call :do_test || exit /b 1
endlocal & exit /b 0

:cfg
call :do_configure || exit /b 1
endlocal & exit /b 0

:build
call :do_build || exit /b 1
endlocal & exit /b 0

:test
call :do_test || exit /b 1
endlocal & exit /b 0

:clean
if exist "%BUILDDIR%" rmdir /s /q "%BUILDDIR%"
endlocal & exit /b 0

:do_configure
"%CMAKE%" -S "%LSO_ROOT%" -B "%BUILDDIR%" -G Ninja ^
  -DCMAKE_MAKE_PROGRAM="%NINJA%" ^
  -DCMAKE_C_COMPILER="%ZIGCC%" ^
  -DCMAKE_CXX_COMPILER="%ZIGCXX%" ^
  -DCMAKE_AR="%ZIGAR%" ^
  -DCMAKE_C_COMPILER_AR="%ZIGAR%" ^
  -DCMAKE_CXX_COMPILER_AR="%ZIGAR%" ^
  -DLSO_BUILD_PS4=OFF -DLSO_BUILD_TESTS=ON
if errorlevel 1 exit /b 1
exit /b 0

:do_build
"%CMAKE%" --build "%BUILDDIR%"
if errorlevel 1 exit /b 1
exit /b 0

:do_test
"%CTEST%" --test-dir "%BUILDDIR%" --output-on-failure
if errorlevel 1 exit /b 1
exit /b 0
