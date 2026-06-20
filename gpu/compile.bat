@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Insiders\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
nvcc -o weak_scanner_cuda.exe weak_scanner_cuda.cu -O3 -arch=sm_86 2>nul
echo Compiled.
pause
