
@echo off
title CodeSeal

echo ==========================
echo       CodeSeal
echo ==========================

if not exist ".venv\Scripts\python.exe" (
    echo Creando entorno virtual...
    py -m venv .venv
)

echo Instalando dependencias...
.venv\Scripts\python.exe -m pip install -r requirements.txt

echo.
echo Iniciando CodeSeal...
.venv\Scripts\python.exe -m core.main

pause
