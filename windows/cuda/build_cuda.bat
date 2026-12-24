@echo off
chcp 65001 >nul
rem ============================================================
rem  build_cuda.bat - 編譯 Crypto1 CUDA kernel
rem  需求: CUDA Toolkit + Visual Studio (含 C++ 工具組)
rem ============================================================
setlocal

set CUDA_HOME=C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v12.8
set VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat

if not exist "%CUDA_HOME%\bin\nvcc.exe" (
    echo [錯誤] 找不到 nvcc: %CUDA_HOME%
    echo 請修改本檔開頭的 CUDA_HOME 路徑
    pause & exit /b 1
)
if not exist "%VCVARS%" (
    for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do (
        set VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat
    )
)

cd /d "%~dp0"
echo [1/2] 設定編譯環境...
call "%VCVARS%" >nul 2>&1
echo [2/2] 編譯中...
"%CUDA_HOME%\bin\nvcc.exe" -O3 -arch=sm_86 -shared -o crypto1_cuda.dll crypto1_kernel.cu
if exist crypto1_cuda.dll (
    echo.
    echo [完成] crypto1_cuda.dll 已產生
) else (
    echo.
    echo [失敗] 編譯錯誤，請檢查上方訊息
    pause & exit /b 1
)
endlocal
