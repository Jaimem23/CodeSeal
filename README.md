# CodeSeal

CodeSeal es una aplicación de línea de comandos desarrollada como práctica de **Criptografía y Seguridad Informática**. Su objetivo es permitir la publicación y verificación de archivos ejecutables mediante huellas criptográficas y firmas digitales.

La aplicación permite registrar autores, proteger sus claves privadas, publicar versiones de programas y comprobar que un archivo descargado conserva la integridad y autenticidad declaradas por su autor.

## Características principales

- **Registro y autenticación de autores** mediante contraseñas protegidas con Argon2id.
- **Generación de claves Ed25519** para firmar y verificar manifiestos.
- **Protección de claves privadas** mediante derivación de claves con Argon2id y cifrado autenticado AES-256-GCM.
- **Cálculo de hash SHA-256** de los archivos, leyendo el contenido por bloques para no cargar el archivo completo en memoria.
- **Publicación de versiones** mediante manifiestos firmados digitalmente.
- **Búsqueda de publicaciones** por nombre de programa, versión o autor.
- **Verificación de archivos descargados**, comprobando la firma del manifiesto y la correspondencia del hash y tamaño del archivo.
- **Detección de versiones anteriores**, utilizando los datos del catálogo para informar de si existe una publicación posterior del mismo autor y programa.

## Tecnologías y algoritmos

| Elemento | Tecnología | Uso |
|---|---|---|
| Lenguaje | Python | Implementación de la aplicación |
| Base de datos | SQLite (`sqlite3`) | Usuarios y publicaciones |
| Derivación de claves | Argon2id | Protección de contraseñas y derivación de la clave de cifrado de la clave privada |
| Cifrado autenticado | AES-256-GCM | Cifrado y autenticación de las claves privadas |
| Función hash | SHA-256 | Huella digital de los archivos |
| Firma digital | Ed25519 | Firma y verificación de manifiestos |

`sqlite3` forma parte de la biblioteca estándar de Python, por lo que no necesita instalarse mediante `pip`. Las dependencias externas del proyecto se encuentran en `requirements.txt`.

### Parámetros criptográficos

La implementación utiliza los siguientes parámetros:

- **SHA-256:** produce una huella de 256 bits (32 bytes).
- **Ed25519:** claves públicas y privadas en formato raw de 32 bytes; las firmas tienen 64 bytes.
- **Argon2id para derivar la clave de cifrado:** `time_cost=3`, `memory_cost=65536` KiB (64 MiB), `parallelism=4` y `hash_len=32` bytes.
- **AES-256-GCM:** clave de 256 bits y nonce de 12 bytes. El modo GCM proporciona confidencialidad e integridad autenticada; la etiqueta de autenticación se comprueba durante el descifrado.

La contraseña de la cuenta se almacena como un hash de contraseña Argon2id, no en texto claro. La derivación de la clave que cifra la clave privada utiliza su propia sal y es independiente del hash de autenticación.

## Estructura del proyecto

```text
CodeSeal/
├── auth/
│   ├── __init__.py
│   └── auth.py
├── core/
│   ├── __init__.py
│   ├── main.py
│   └── code_seal.py
├── cripto/
│   ├── __init__.py
│   ├── cifrado.py
│   └── integridad.py
├── database/
│   ├── __init__.py
│   └── database.py
├── tests/
│   ├── test_integridad.py
│   ├── test_cifrado.py
│   ├── test_code_seal.py
│   ├── test_publicacion.py
│   └── test_verificacion.py
├── .gitignore
├── requirements.txt
└── README.md
```

La base de datos SQLite se crea en `database/database.db` cuando se inicializa la aplicación. Este archivo es local y no debe incluirse en el repositorio.

## Requisitos previos

- Python 3.10 o superior.
- `pip`, para instalar las dependencias del proyecto.

Se recomienda utilizar un entorno virtual para aislar las dependencias de CodeSeal del resto del sistema.

## Instalación

Clona o descarga el proyecto y sitúate en el directorio raíz, es decir, en la carpeta que contiene `requirements.txt`.

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Si PowerShell impide activar el entorno virtual por la política de ejecución, puede utilizarse la terminal `cmd`:

```cmd
.venv\Scripts\activate.bat
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Ejecución

Desde el directorio raíz del proyecto y con el entorno virtual activado:

```bash
python -m core.main
```

La aplicación presenta un menú de línea de comandos con las siguientes operaciones:

1. **Registrarse:** crea una cuenta de autor.
2. **Iniciar sesión:** autentica al usuario.
3. **Publicar un programa:** solicita el archivo, los datos de la publicación y la contraseña necesaria para desbloquear la clave privada.
4. **Buscar programas:** consulta las publicaciones registradas.
5. **Verificar un programa descargado:** permite seleccionar una publicación y comprobar un archivo local.
6. **Cerrar sesión:** finaliza la sesión actual.
0. **Salir:** cierra la aplicación.

Los nombres de programa y las versiones se utilizan para organizar el catálogo. La verificación criptográfica se realiza sobre el manifiesto firmado y el archivo, no sobre el nombre que se muestra en el catálogo.

## Cómo funciona una publicación

1. El autor se registra y CodeSeal genera un par de claves Ed25519.
2. La clave privada se cifra antes de almacenarse. Para ello se deriva una clave AES-256 mediante Argon2id y se utiliza AES-256-GCM.
3. Al publicar un archivo, CodeSeal calcula su SHA-256 y obtiene también su tamaño.
4. Se genera un manifiesto con los metadatos de la publicación y la huella del archivo.
5. El manifiesto se firma con la clave privada Ed25519 del autor.
6. Se almacena la publicación junto con su manifiesto y firma en SQLite.

## Cómo funciona una verificación

1. El usuario selecciona la publicación correspondiente y el archivo descargado.
2. CodeSeal obtiene la clave pública asociada al autor y comprueba la firma Ed25519 del manifiesto.
3. Valida la estructura y los datos del manifiesto.
4. Calcula el SHA-256 y el tamaño del archivo recibido.
5. Compara los valores calculados con los valores protegidos por la firma del manifiesto.

Si la firma y los datos coinciden, el archivo supera las comprobaciones implementadas. Si el archivo se ha modificado, la firma no es válida o no se puede acceder al archivo, CodeSeal informa del resultado correspondiente.

**Una verificación satisfactoria no demuestra que un programa sea benigno o esté libre de vulnerabilidades.** Indica que el archivo coincide con el contenido descrito en un manifiesto cuya firma se ha podido verificar con la clave pública utilizada por la aplicación.

## Modelo de confianza y limitaciones

En esta versión, la clave pública del autor se obtiene de la base de datos SQLite local. Por tanto, CodeSeal verifica que la firma corresponde a esa clave pública, pero **todavía no dispone de una infraestructura independiente que demuestre que la clave pertenece realmente a la identidad declarada del autor**.

Un atacante que solo pueda modificar el archivo descargado no podrá hacer que coincida con el hash firmado sin que la comprobación detecte la modificación. Sin embargo, si un atacante puede alterar libremente la base de datos, podría sustituir datos de confianza, eliminar publicaciones o manipular el catálogo. La base de datos local no debe considerarse un registro externo e inmutable.

La indicación de si una publicación es la última versión se calcula a partir de los datos del catálogo. Es información organizativa y **no forma parte de la garantía criptográfica del manifiesto**. La modificación o eliminación de registros puede afectar a la información mostrada sobre las versiones disponibles.

### Posible integración PKI

Como mejora futura, CodeSeal podría incorporar una infraestructura PKI basada en certificados X.509. Una autoridad certificadora (CA) externa permitiría vincular de forma verificable las identidades de los autores con sus claves públicas. También podrían añadirse comprobaciones de vigencia y revocación de certificados.

La clave privada de la CA tendría que mantenerse fuera de la base de datos y del repositorio. La clave pública o certificado raíz de confianza tendría que distribuirse mediante un canal de confianza independiente. Esta funcionalidad **no forma parte de la implementación actual**.

## Seguridad y gestión de secretos

- No se deben incluir contraseñas reales, claves privadas, certificados privados ni datos personales innecesarios en el repositorio.
- No se deben guardar contraseñas ni claves privadas en el código fuente, en el README o en archivos de configuración versionados.
- No se debe compartir ni subir `database/database.db` si contiene datos de usuarios o información que no deba distribuirse.
- El directorio `.venv/`, los archivos temporales y la base de datos local deben permanecer fuera del control de versiones.
- La clave privada de cada autor se almacena cifrada; solo se descifra temporalmente cuando se necesita firmar una publicación. No debe imprimirse por pantalla ni registrarse en logs.
- La pérdida de la contraseña que protege una clave privada puede impedir desbloquearla. La contraseña no puede recuperarse a partir del contenido cifrado.

Para entregar o compartir el proyecto, se debe proporcionar el código y las instrucciones de instalación, no una base de datos personal ni claves privadas reales.

## Pruebas

Los tests del proyecto se ejecutan desde el directorio raíz:

```bash
python -m pip install pytest
pytest tests/ -v
```

La batería de pruebas debe comprobar tanto los casos correctos como los fallos esperados. Entre otros, conviene verificar:

- Cálculo de SHA-256 y tratamiento de archivos inexistentes o no accesibles.
- Generación de claves y firma/verificación Ed25519.
- Rechazo de firmas modificadas o verificadas con una clave incorrecta.
- Cifrado y descifrado de claves privadas.
- Rechazo de contraseñas incorrectas y datos cifrados o etiquetas GCM alterados.
- Registro, autenticación y desbloqueo de claves.
- Publicación y búsqueda de versiones.
- Verificación de publicaciones correctas y detección de archivos modificados.
- Gestión de errores y aislamiento de las pruebas respecto a la base de datos de desarrollo.

Las pruebas deben utilizar archivos y bases de datos temporales, de modo que no alteren los datos de uso normal.

## Dependencias

Las dependencias externas y sus versiones deben estar declaradas en `requirements.txt`. Para instalar exactamente las dependencias declaradas:

```bash
pip install -r requirements.txt
```

La biblioteca `sqlite3` pertenece a la biblioteca estándar de Python y no debe añadirse a `requirements.txt`.

## Información académica

**Proyecto:** CodeSeal  
**Asignatura:** Criptografía y Seguridad Informática  
**Descripción:** aplicación para publicar y verificar archivos mediante hashes criptográficos y firmas digitales.