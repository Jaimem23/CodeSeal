@echo off
setlocal EnableExtensions
title CodeSeal
cd /d "%~dp0"

rem ==========================================================
rem  CodeSeal - Lanzador para Windows
rem
rem  Uso:
rem    run.bat          Prepara el entorno y abre CodeSeal
rem    run.bat test     Prepara el entorno y ejecuta los tests
rem
rem  Primera ejecucion: crea .venv e instala requirements.txt.
rem  Siguientes ejecuciones: solo reinstala si requirements.txt cambia.
rem ==========================================================

set "VENV_DIR=.venv"
set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"
set "STAMP=%VENV_DIR%\requirements.installed.txt"
set "MODE=%~1"
set "PY_CMD="
set "EXITCODE=0"

echo ==========================================
echo                CodeSeal
echo ==========================================
echo.

rem --- Comprobaciones previas -------------------------------
if "%MODE%"=="" goto :mode_ok
if /i "%MODE%"=="test" goto :mode_ok
echo [ERROR] Opcion desconocida: %MODE%
echo         Uso: run.bat         abre CodeSeal
echo              run.bat test    ejecuta los tests
goto :fail
:mode_ok

if exist "requirements.txt" goto :requirements_ok
echo [ERROR] No se encuentra requirements.txt en %CD%
echo         Este script debe estar en la carpeta raiz del proyecto.
goto :fail
:requirements_ok

rem --- Entorno virtual --------------------------------------
if exist "%VENV_PYTHON%" goto :have_venv

py -3 --version >nul 2>nul
if not errorlevel 1 set "PY_CMD=py -3"
if defined PY_CMD goto :create_venv

python --version >nul 2>nul
if not errorlevel 1 set "PY_CMD=python"
if defined PY_CMD goto :create_venv

echo [ERROR] No se ha encontrado Python 3.
echo         Instalalo desde https://www.python.org/downloads/
echo         y marca la opcion "Add python.exe to PATH" al instalar.
goto :fail

:create_venv
echo Creando el entorno virtual en %VENV_DIR% ...
%PY_CMD% -m venv "%VENV_DIR%"
if errorlevel 1 (
    echo [ERROR] No se pudo crear el entorno virtual.
    goto :fail
)

:have_venv
"%VENV_PYTHON%" --version

rem --- Dependencias -----------------------------------------
rem Si requirements.txt es identico a la copia guardada, no hace falta reinstalar.
fc /b "requirements.txt" "%STAMP%" >nul 2>nul
if not errorlevel 1 goto :run

echo Instalando dependencias ...
"%VENV_PYTHON%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
    echo [ERROR] No se pudieron instalar las dependencias.
    echo         Comprueba la conexion a Internet y vuelve a intentarlo.
    goto :fail
)
copy /y "requirements.txt" "%STAMP%" >nul
echo Dependencias instaladas.
echo.

rem --- Ejecucion --------------------------------------------
:run
if /i "%MODE%"=="test" goto :tests

echo Iniciando CodeSeal ...
echo.
"%VENV_PYTHON%" -m core.main
set "EXITCODE=%errorlevel%"
goto :end

:tests
echo Ejecutando los tests ...
echo.
"%VENV_PYTHON%" -m pytest -v
set "EXITCODE=%errorlevel%"
goto :end

:end
echo.
rem Con doble clic no hay argumentos: se espera una tecla para que la ventana no se cierre.
if "%MODE%"=="" pause
exit /b %EXITCODE%

:fail
echo.
pause
exit /b 1