# CodeSeal

CodeSeal es una aplicación de línea de comandos para publicar y
verificar la integridad y autenticidad de archivos mediante SHA-256 y
firmas digitales Ed25519. Las claves privadas se protegen mediante
derivación de clave Argon2id y cifrado AES-256-GCM. La aplicación
utiliza SQLite para almacenar usuarios y publicaciones.

## Requisitos

-   **Python 3.10 o superior**.
-   El archivo `requirements.txt` debe estar en la carpeta raíz del
    proyecto. Contiene las dependencias que se instalan para ejecutar
    CodeSeal.
-   En Linux, **GNU Make es opcional**. Puedes utilizarlo para preparar
    y ejecutar el proyecto con `make run` desde un entorno limpio.
-   Conexión a Internet durante la instalación de las dependencias.

## Estructura del proyecto

``` text
CodeSeal/
├── auth/
├── core/
├── cripto/
├── database/
├── tests/
├── requirements.txt
├── Makefile
├── run.bat
└── README.md
```

## Instalación y ejecución en Windows

Primero, instala Python 3.10 o superior desde
[python.org](https://www.python.org/downloads/). Durante la instalación,
activa la opción **Add Python to PATH**.

Asegúrate de que `requirements.txt` y `run.bat` están en la carpeta raíz
de CodeSeal.

### Método 1: ejecutar mediante `run.bat` (recomendado)

Abre la carpeta del proyecto y ejecuta `run.bat` haciendo doble clic o
desde una terminal:

``` powershell
.\run.bat
```

El archivo por lotes realiza automáticamente estos pasos:

1.  Crea el entorno virtual `.venv` si todavía no existe.
2.  Instala las dependencias indicadas en `requirements.txt`.
3.  Inicia CodeSeal.

Este método necesita que Python esté instalado en el sistema. No
necesitas crear manualmente el entorno virtual ni instalar las
dependencias previamente.

### Método 2: instalación y ejecución manual

Abre PowerShell o una terminal en la carpeta raíz del proyecto y
ejecuta:

1.  Crear el entorno virtual:

    ``` powershell
    py -m venv .venv
    ```

2.  Actualizar `pip` e instalar las dependencias:

    ``` powershell
    .venv\Scripts\python.exe -m pip install --upgrade pip
    .venv\Scripts\python.exe -m pip install -r requirements.txt
    ```

3.  Ejecutar CodeSeal:

    ``` powershell
    .venv\Scripts\python.exe -m core.main
    ```

## Instalación y ejecución en Linux

Comprueba que tienes Python 3.10 o superior:

``` bash
python3 --version
```

Abre una terminal en la carpeta raíz del proyecto. Asegúrate de que
`requirements.txt` está en esa carpeta.

### Método 1: utilizar GNU Make (opcional)

Si tienes GNU Make instalado, puedes preparar y ejecutar el proyecto
desde un entorno limpio con:

``` bash
make run
```

El objetivo `run` depende de `install`. Por tanto, si `.venv` todavía no
existe, el Makefile:

1.  Crea el entorno virtual `.venv`.
2.  Actualiza `pip`.
3.  Instala las dependencias de `requirements.txt`.
4.  Ejecuta CodeSeal.

También puedes separar la instalación y la ejecución:

``` bash
make install
make run
```

GNU Make no es un requisito de CodeSeal; es únicamente una herramienta
para automatizar estos pasos.

### Método 2: instalación y ejecución manual (sin GNU Make)

Si no tienes GNU Make o prefieres no utilizarlo, ejecuta estos comandos
desde la raíz del proyecto:

1.  Crear el entorno virtual:

    ``` bash
    python3 -m venv .venv
    ```

2.  Actualizar `pip` e instalar las dependencias:

    ``` bash
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -r requirements.txt
    ```

3.  Ejecutar CodeSeal:

    ``` bash
    .venv/bin/python -m core.main
    ```

## Ejecución de las pruebas

Con el entorno virtual creado y las dependencias instaladas, ejecuta
desde la raíz del proyecto:

**Windows**

``` powershell
.venv\Scripts\python.exe -m pytest -v
```

**Linux**

``` bash
.venv/bin/python -m pytest -v
```

En Linux, si tienes GNU Make, también puedes ejecutar:

``` bash
make test
```

Este objetivo instala las herramientas de desarrollo (`pytest` y
`pytest-cov`) y ejecuta la suite de pruebas.

Para generar un informe de cobertura en Linux:

``` bash
make coverage
```

También puedes hacerlo manualmente, instalando primero `pytest-cov`:

``` bash
.venv/bin/python -m pip install pytest-cov
.venv/bin/python -m pytest --cov=auth --cov=core --cov=cripto --cov=database --cov-report=term-missing
```

## Base de datos

CodeSeal utiliza SQLite. En modo de desarrollo, la base de datos se crea
en `database/database.db` al iniciar la aplicación, si todavía no
existe. No es necesario instalar SQLite por separado: `sqlite3` forma
parte de la biblioteca estándar de Python.

## Dependencias principales

Las dependencias de ejecución se encuentran en `requirements.txt`:

-   `cryptography`: operaciones criptográficas, incluyendo Ed25519 y
    AES-GCM.
-   `argon2-cffi`: derivación y verificación de contraseñas mediante
    Argon2id.

Las pruebas utilizan `pytest`. Para generar informes de cobertura se
utiliza `pytest-cov`.
