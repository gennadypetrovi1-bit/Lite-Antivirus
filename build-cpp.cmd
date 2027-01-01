@echo off
setlocal
cd /d "%~dp0"
if not exist .build mkdir .build
if exist ".build\w64devkit\bin\g++.exe" set "PATH=%CD%\.build\w64devkit\bin;%PATH%"
set "CXXFLAGS=-std=c++17 -DUNICODE -D_UNICODE -static -Os -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security -s -Wl,--dynamicbase,--nxcompat,--high-entropy-va"
set "LIBS=.build\lite.o -lcrypt32 -lbcrypt -lole32 -luuid -lshell32 -lgdi32 -lgdiplus -lcomdlg32 -lwinhttp -ldwmapi -lwintrust -lshlwapi -ladvapi32 -luserenv -ltaskschd -loleaut32 -lpsapi"
windres -i cpp\lite.rc -o .build\lite.o || exit /b 1
if "%1"=="perf" (
  g++ %CXXFLAGS% cpp\perf_test.cpp -o .build\perf_test.exe %LIBS% || exit /b 1
  .build\perf_test.exe || exit /b 1
  exit /b 0
)
if "%1"=="test" (
  g++ %CXXFLAGS% cpp\startup_test.cpp -o .build\startup_test.exe %LIBS% || exit /b 1
  .build\startup_test.exe || exit /b 1
  g++ %CXXFLAGS% -municode cpp\explorer_test.cpp -o .build\explorer_test.exe %LIBS% || exit /b 1
  .build\explorer_test.exe || exit /b 1
  g++ %CXXFLAGS% cpp\cli_test.cpp -o .build\cli_test.exe %LIBS% || exit /b 1
  .build\cli_test.exe || exit /b 1
  g++ %CXXFLAGS% cpp\tests.cpp -o .build\unit.exe %LIBS% || exit /b 1
  .build\unit.exe || exit /b 1
  exit /b 0
)
g++ %CXXFLAGS% -mwindows -municode cpp\main.cpp -o .build\LiteAntivirus.exe %LIBS% || exit /b 1
.build\LiteAntivirus.exe --preview
if errorlevel 1 exit /b 1
copy /b /y .build\LiteAntivirus.exe "lite antivirus 1.1.7.exe"
